import hashlib
import importlib
import json
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path

import pytest

from backend import backup_admin_security_db as backup_utility


SENSITIVE_MARKERS = (
    "SYNTHETIC_PRIVATE_USERNAME",
    "SYNTHETIC_PRIVATE_PASSWORD_HASH",
    "SYNTHETIC_PRIVATE_SESSION_TOKEN",
    "SYNTHETIC_PRIVATE_IP_ADDRESS",
)


def _create_synthetic_database(path: Path, *, include_all_tables: bool = True) -> None:
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            """
            CREATE TABLE admin_users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                full_name TEXT,
                password_hash TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO admin_users VALUES (1, ?, 'Synthetic User', ?)",
            (SENSITIVE_MARKERS[0], SENSITIVE_MARKERS[1]),
        )
        if include_all_tables:
            connection.execute(
                """
                CREATE TABLE admin_sessions (
                    id INTEGER PRIMARY KEY,
                    token_hash TEXT NOT NULL,
                    ip_address TEXT
                )
                """
            )
            connection.execute(
                "INSERT INTO admin_sessions VALUES (1, ?, ?)",
                (SENSITIVE_MARKERS[2], SENSITIVE_MARKERS[3]),
            )
            connection.execute(
                """
                CREATE TABLE login_attempts (
                    id INTEGER PRIMARY KEY,
                    username TEXT,
                    ip_address TEXT
                )
                """
            )
            connection.execute(
                "INSERT INTO login_attempts VALUES (1, ?, ?)",
                (SENSITIVE_MARKERS[0], SENSITIVE_MARKERS[3]),
            )
        connection.commit()
    finally:
        connection.close()


def _create_wal_database(path: Path) -> sqlite3.Connection:
    writer = sqlite3.connect(path)
    reader = None
    try:
        assert writer.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.executescript(
            """
            CREATE TABLE admin_users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                full_name TEXT,
                password_hash TEXT NOT NULL
            );
            CREATE TABLE admin_sessions (
                id INTEGER PRIMARY KEY,
                token_hash TEXT NOT NULL,
                ip_address TEXT
            );
            CREATE TABLE login_attempts (
                id INTEGER PRIMARY KEY,
                username TEXT,
                ip_address TEXT
            );
            INSERT INTO admin_users VALUES (1, 'WAL_SYNTHETIC_USER', 'Synthetic', 'WAL_HASH');
            INSERT INTO admin_sessions VALUES (1, 'WAL_TOKEN', '127.0.0.1');
            """
        )
        writer.commit()
        reader = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        reader.execute("BEGIN")
        reader.execute("SELECT id FROM admin_users").fetchall()
        writer.close()
        writer = None
        return reader
    except BaseException:
        if reader is not None:
            reader.close()
        raise
    finally:
        if writer is not None:
            writer.close()


def _database_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _schema_signature(path: Path):
    with closing(sqlite3.connect(path)) as connection:
        return connection.execute(
            """
            SELECT type, name, tbl_name, sql
            FROM sqlite_master
            WHERE name NOT LIKE 'sqlite_%'
            ORDER BY type, name
            """
        ).fetchall()


def _assert_no_sensitive_markers(text: str) -> None:
    for marker in SENSITIVE_MARKERS:
        assert marker not in text


def _assert_no_staging_workspaces(parent: Path) -> None:
    assert not list(parent.glob(f"{backup_utility.STAGING_PREFIX}*"))


def test_successful_backup_is_consistent_and_keeps_source_unchanged(tmp_path, capsys):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "verified-backup.db"
    _create_synthetic_database(source)
    source_hash_before = _database_sha256(source)

    exit_code = backup_utility.main(
        [str(source), str(destination), "--confirm-writers-stopped"]
    )

    output = capsys.readouterr().out
    cli_report = json.loads(output)
    assert exit_code == 0
    assert destination.is_file()
    assert source_hash_before == _database_sha256(source)
    assert cli_report["source_sha256_before"] == source_hash_before
    assert cli_report["source_sha256_after"] == source_hash_before
    assert cli_report["source_unchanged"] is True
    assert cli_report["sidecars_unchanged"] is True
    assert cli_report["backup_integrity"] == "ok"
    _assert_no_sensitive_markers(output)
    assert _schema_signature(source) == _schema_signature(destination)

    with closing(sqlite3.connect(destination)) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        table_names = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {"admin_users", "admin_sessions", "login_attempts"} <= table_names
        assert connection.execute(
            "SELECT username, password_hash FROM admin_users WHERE id = 1"
        ).fetchone() == (SENSITIVE_MARKERS[0], SENSITIVE_MARKERS[1])
        assert connection.execute(
            "SELECT token_hash, ip_address FROM admin_sessions WHERE id = 1"
        ).fetchone() == (SENSITIVE_MARKERS[2], SENSITIVE_MARKERS[3])

    report = backup_utility.create_backup(
        source,
        tmp_path / "second-verified-backup.db",
        writers_stopped_confirmed=True,
    )
    assert report.source_sha256_before == source_hash_before
    assert report.source_sha256_after == source_hash_before
    assert report.source_unchanged is True
    assert report.sidecars_unchanged is True
    assert report.backup_integrity == "ok"
    assert report.tables_verified == ("admin_sessions", "admin_users", "login_attempts")


def test_backup_permissions_are_restricted_where_supported(tmp_path):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "verified-backup.db"
    _create_synthetic_database(source)

    backup_utility.create_backup(
        source,
        destination,
        writers_stopped_confirmed=True,
    )

    if backup_utility.os.name == "posix":
        assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    elif backup_utility.os.name == "nt":
        owner_sid, entries = backup_utility._windows_acl_details(destination)
        assert entries == ((0, 0, backup_utility.FILE_ALL_ACCESS, owner_sid),)


def test_existing_destination_is_never_overwritten(tmp_path):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "existing-backup.db"
    original_contents = b"existing destination must remain unchanged"
    _create_synthetic_database(source)
    destination.write_bytes(original_contents)

    with pytest.raises(backup_utility.BackupUtilityError, match="already exists"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert destination.read_bytes() == original_contents


def test_destination_inside_repository_is_rejected_without_creation(tmp_path):
    source = tmp_path / "synthetic-source.db"
    destination = backup_utility.REPOSITORY_ROOT / "synthetic-forbidden-backup.db"
    _create_synthetic_database(source)

    with pytest.raises(backup_utility.BackupUtilityError, match="outside the repository"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert not destination.exists()


def test_missing_source_is_rejected(tmp_path):
    with pytest.raises(backup_utility.BackupUtilityError, match="Source database"):
        backup_utility.create_backup(
            tmp_path / "missing.db",
            tmp_path / "backup.db",
            writers_stopped_confirmed=True,
        )


def test_missing_operator_confirmation_is_rejected(tmp_path):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)

    with pytest.raises(backup_utility.BackupUtilityError, match="Confirm that all processes"):
        backup_utility.create_backup(source, destination)

    assert not destination.exists()


@pytest.mark.parametrize("invalid_contents", [b"not a sqlite database", b""])
def test_corrupted_or_invalid_source_is_rejected_without_sensitive_errors(
    tmp_path, invalid_contents
):
    source = tmp_path / "invalid-source.db"
    destination = tmp_path / "backup.db"
    source.write_bytes(invalid_contents + SENSITIVE_MARKERS[1].encode("utf-8"))

    with pytest.raises(backup_utility.BackupUtilityError) as error:
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    _assert_no_sensitive_markers(str(error.value))
    assert str(source) not in str(error.value)
    assert not destination.exists()


def test_missing_expected_tables_are_rejected(tmp_path):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source, include_all_tables=False)

    with pytest.raises(backup_utility.BackupUtilityError, match="required tables"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert not destination.exists()


def test_source_sidecar_state_changes_are_detected_and_partial_backup_removed(
    tmp_path, monkeypatch
):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_snapshot = backup_utility._snapshot_sidecars
    calls = 0

    def changing_snapshot(path):
        nonlocal calls
        calls += 1
        state = original_snapshot(path)
        if calls == 2:
            return state + (("-wal", True, 1, "changed"),)
        return state

    monkeypatch.setattr(backup_utility, "_snapshot_sidecars", changing_snapshot)

    with pytest.raises(backup_utility.BackupUtilityError, match="sidecars changed"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert calls == 2
    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_importing_utility_does_not_open_a_database(monkeypatch):
    def unexpected_connect(*args, **kwargs):
        pytest.fail("Importing the utility must not open a database.")

    monkeypatch.setattr(sqlite3, "connect", unexpected_connect)
    importlib.reload(backup_utility)


def test_database_connections_close_after_success_and_failure(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_connect = sqlite3.connect
    connections = []

    def tracked_connect(*args, **kwargs):
        connection = original_connect(*args, **kwargs)
        connections.append(connection)
        return connection

    monkeypatch.setattr(backup_utility.sqlite3, "connect", tracked_connect)
    backup_utility.create_backup(
        source,
        destination,
        writers_stopped_confirmed=True,
    )
    assert len(connections) == 2
    for connection in connections:
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            connection.execute("SELECT 1")

    monkeypatch.setattr(backup_utility.sqlite3, "connect", original_connect)
    invalid_source = tmp_path / "invalid-source.db"
    invalid_destination = tmp_path / "invalid-backup.db"
    _create_synthetic_database(invalid_source, include_all_tables=False)
    failed_connections = []

    def tracked_failure_connect(*args, **kwargs):
        connection = original_connect(*args, **kwargs)
        failed_connections.append(connection)
        return connection

    monkeypatch.setattr(backup_utility.sqlite3, "connect", tracked_failure_connect)
    with pytest.raises(backup_utility.BackupUtilityError):
        backup_utility.create_backup(
            invalid_source,
            invalid_destination,
            writers_stopped_confirmed=True,
        )
    assert len(failed_connections) == 1
    with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
        failed_connections[0].execute("SELECT 1")


def test_cli_errors_and_success_output_never_expose_record_contents(tmp_path, capsys):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "verified-backup.db"
    _create_synthetic_database(source)

    assert backup_utility.main(
        [str(source), str(destination), "--confirm-writers-stopped"]
    ) == 0
    _assert_no_sensitive_markers(capsys.readouterr().out)

    invalid_source = tmp_path / "invalid-source.db"
    invalid_source.write_bytes(SENSITIVE_MARKERS[1].encode("utf-8"))
    assert backup_utility.main(
        [
            str(invalid_source),
            str(tmp_path / "invalid-backup.db"),
            "--confirm-writers-stopped",
        ]
    ) == 1
    error_output = capsys.readouterr().err
    _assert_no_sensitive_markers(error_output)
    assert str(invalid_source) not in error_output


def test_cli_argument_errors_do_not_echo_paths_or_record_values(tmp_path, capsys):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    private_argument = "SYNTHETIC_PRIVATE_ARGUMENT"

    exit_code = backup_utility.main(
        [str(source), str(destination), "--invalid-option", private_argument]
    )

    captured = capsys.readouterr()
    assert exit_code == 1
    assert str(source) not in captured.out + captured.err
    assert private_argument not in captured.out + captured.err


def test_wal_mode_backup_verifies_integrity_schema_and_source_state(tmp_path):
    source = tmp_path / "synthetic-wal-source.db"
    destination = tmp_path / "wal-backup.db"
    reader = _create_wal_database(source)
    try:
        wal_path = Path(f"{source}-wal")
        assert wal_path.is_file()
        source_hash = _database_sha256(source)
        wal_hash = _database_sha256(wal_path)

        report = backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

        assert report.source_sha256_before == report.source_sha256_after == source_hash
        assert report.source_unchanged is True
        assert report.sidecars_unchanged is True
        assert _database_sha256(wal_path) == wal_hash
        assert _schema_signature(source) == _schema_signature(destination)
        with closing(sqlite3.connect(destination)) as connection:
            assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert connection.execute(
                "SELECT username FROM admin_users WHERE id = 1"
            ).fetchone() == ("WAL_SYNTHETIC_USER",)
    finally:
        reader.close()
    _assert_no_staging_workspaces(tmp_path)


def test_wal_access_failure_is_sanitized_and_does_not_publish(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-wal-source.db"
    destination = tmp_path / "wal-backup.db"
    reader = _create_wal_database(source)

    def denied_readonly_connection(_source):
        raise sqlite3.OperationalError("private database path and record data")

    monkeypatch.setattr(backup_utility, "_readonly_connection", denied_readonly_connection)
    try:
        with pytest.raises(backup_utility.BackupUtilityError) as error:
            backup_utility.create_backup(
                source,
                destination,
                writers_stopped_confirmed=True,
            )
        _assert_no_sensitive_markers(str(error.value))
        assert str(source) not in str(error.value)
        assert "private database path" not in str(error.value)
        assert not destination.exists()
    finally:
        reader.close()
    _assert_no_staging_workspaces(tmp_path)


@pytest.mark.parametrize("suffix", ["-journal", "-wal"])
def test_existing_destination_sidecars_are_preserved(tmp_path, suffix):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    existing_sidecar = Path(f"{destination}{suffix}")
    original_contents = b"pre-existing synthetic sidecar"
    _create_synthetic_database(source)
    existing_sidecar.write_bytes(original_contents)

    with pytest.raises(backup_utility.BackupUtilityError):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert existing_sidecar.read_bytes() == original_contents
    assert not destination.exists()


def test_same_resolved_source_and_destination_are_rejected(tmp_path):
    source = tmp_path / "synthetic-source.db"
    _create_synthetic_database(source)
    original_hash = _database_sha256(source)
    same_file = source.parent / "." / source.name

    with pytest.raises(backup_utility.BackupUtilityError, match="different files"):
        backup_utility.create_backup(
            source,
            same_file,
            writers_stopped_confirmed=True,
        )

    assert _database_sha256(source) == original_hash


def test_source_symlink_resolves_to_and_backs_up_synthetic_target(tmp_path):
    source = tmp_path / "synthetic-source.db"
    source_link = tmp_path / "synthetic-source-link.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    try:
        source_link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are unavailable on this platform.")

    report = backup_utility.create_backup(
        source_link,
        destination,
        writers_stopped_confirmed=True,
    )

    assert report.source_unchanged is True
    assert destination.is_file()
    assert source_link.is_symlink()


def test_destination_symlink_is_rejected_without_changing_target(tmp_path):
    source = tmp_path / "synthetic-source.db"
    target = tmp_path / "existing-target.db"
    destination_link = tmp_path / "backup-link.db"
    original_contents = b"synthetic destination target"
    _create_synthetic_database(source)
    target.write_bytes(original_contents)
    try:
        destination_link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("File symlinks are unavailable on this platform.")

    with pytest.raises(backup_utility.BackupUtilityError, match="already exists"):
        backup_utility.create_backup(
            source,
            destination_link,
            writers_stopped_confirmed=True,
        )

    assert target.read_bytes() == original_contents
    assert destination_link.is_symlink()


def test_parent_directory_symlink_is_resolved_safely(tmp_path):
    source = tmp_path / "synthetic-source.db"
    real_parent = tmp_path / "real-backup-directory"
    parent_link = tmp_path / "backup-directory-link"
    _create_synthetic_database(source)
    real_parent.mkdir()
    try:
        parent_link.symlink_to(real_parent, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("Directory symlinks are unavailable on this platform.")

    report = backup_utility.create_backup(
        source,
        parent_link / "backup.db",
        writers_stopped_confirmed=True,
    )

    assert report.backup_integrity == "ok"
    assert (real_parent / "backup.db").is_file()
    assert not (parent_link / "backup.db").is_symlink()


def test_destination_permission_failure_cleans_staging_and_does_not_publish(
    tmp_path, monkeypatch
):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_apply = backup_utility._apply_restrictive_permissions

    def fail_for_file(path, *, is_directory=False):
        if not is_directory:
            raise OSError("private destination permission detail")
        original_apply(path, is_directory=True)

    monkeypatch.setattr(backup_utility, "_apply_restrictive_permissions", fail_for_file)

    with pytest.raises(backup_utility.BackupUtilityError) as error:
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert "private destination permission detail" not in str(error.value)
    assert "Backup operation failed" in str(error.value)
    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_backup_api_failure_cleans_staged_destination_and_connections(
    tmp_path, monkeypatch
):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_connect = sqlite3.connect
    connections = []

    def tracked_connect(*args, **kwargs):
        connection = original_connect(*args, **kwargs)
        connections.append(connection)
        return connection

    def fail_backup(_source_connection, _destination_connection):
        raise sqlite3.OperationalError("private path and record marker")

    monkeypatch.setattr(backup_utility.sqlite3, "connect", tracked_connect)
    monkeypatch.setattr(backup_utility, "_copy_database", fail_backup)

    with pytest.raises(backup_utility.BackupUtilityError) as error:
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert "private path" not in str(error.value)
    assert not destination.exists()
    assert len(connections) == 2
    for connection in connections:
        with pytest.raises(sqlite3.ProgrammingError, match="closed database"):
            connection.execute("SELECT 1")
    _assert_no_staging_workspaces(tmp_path)


def test_integrity_verification_failure_cleans_staging(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_verify = backup_utility._verify_integrity
    calls = 0

    def fail_backup_integrity(connection):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise backup_utility.BackupUtilityError("synthetic integrity failure")
        original_verify(connection)

    monkeypatch.setattr(backup_utility, "_verify_integrity", fail_backup_integrity)
    with pytest.raises(backup_utility.BackupUtilityError, match="integrity failure"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert calls == 2
    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_schema_comparison_failure_cleans_staging(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_signature = backup_utility._schema_signature
    calls = 0

    def mismatch_backup_schema(connection):
        nonlocal calls
        calls += 1
        signature = original_signature(connection)
        return signature if calls == 1 else ()

    monkeypatch.setattr(backup_utility, "_schema_signature", mismatch_backup_schema)
    with pytest.raises(backup_utility.BackupUtilityError, match="schema does not match"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert calls == 2
    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_source_change_during_backup_is_detected(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_hash = backup_utility._sha256_file
    source_hash_calls = 0

    def change_source_before_final_hash(path):
        nonlocal source_hash_calls
        if path == source:
            source_hash_calls += 1
            if source_hash_calls == 2:
                with path.open("ab") as database_file:
                    database_file.write(b"synthetic concurrent change")
        return original_hash(path)

    monkeypatch.setattr(backup_utility, "_sha256_file", change_source_before_final_hash)
    with pytest.raises(backup_utility.BackupUtilityError, match="changed during backup"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert source_hash_calls == 2
    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_keyboard_interrupt_cleans_up_and_is_reraised(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)

    def interrupt_backup(_source_connection, _destination_connection):
        raise KeyboardInterrupt

    monkeypatch.setattr(backup_utility, "_copy_database", interrupt_backup)
    with pytest.raises(KeyboardInterrupt):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_concurrent_destination_sidecar_is_preserved(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    sidecar = Path(f"{destination}-wal")
    marker = b"created concurrently by another process"
    _create_synthetic_database(source)
    original_copy = backup_utility._copy_database

    def create_sidecar_during_backup(source_connection, destination_connection):
        original_copy(source_connection, destination_connection)
        sidecar.write_bytes(marker)

    monkeypatch.setattr(backup_utility, "_copy_database", create_sidecar_during_backup)
    with pytest.raises(backup_utility.BackupUtilityError, match="already exists"):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert sidecar.read_bytes() == marker
    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def _create_cleanup_workspace(tmp_path: Path) -> tuple[Path, Path, tuple[int, int]]:
    workspace = tmp_path / f"{backup_utility.STAGING_PREFIX}synthetic"
    workspace.mkdir()
    database = workspace / backup_utility.STAGED_DATABASE_NAME
    database.write_bytes(b"synthetic staged database")
    return workspace, database, backup_utility._identity_from_stat(database.lstat())


def test_cleanup_preserves_concurrently_created_staging_sidecar(tmp_path):
    workspace, database, database_identity = _create_cleanup_workspace(tmp_path)
    sidecar = Path(f"{database}-wal")
    marker = b"concurrent synthetic sidecar"
    sidecar.write_bytes(marker)

    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="cleanup could not be verified",
    ):
        backup_utility._cleanup_workspace(
            workspace,
            backup_utility._identity_from_stat(workspace.lstat()),
            {database.name: database_identity},
        )

    assert database.read_bytes() == b"synthetic staged database"
    assert sidecar.read_bytes() == marker
    sidecar.unlink()
    database.unlink()
    workspace.rmdir()


def test_cleanup_refuses_artifact_with_mismatched_identity(tmp_path):
    workspace, database, database_identity = _create_cleanup_workspace(tmp_path)
    wrong_identity = (database_identity[0], database_identity[1] + 1)

    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="cleanup could not be verified",
    ):
        backup_utility._cleanup_workspace(
            workspace,
            backup_utility._identity_from_stat(workspace.lstat()),
            {database.name: wrong_identity},
        )

    assert database.is_file()
    database.unlink()
    workspace.rmdir()


def test_cleanup_refuses_staged_database_without_recorded_identity(tmp_path):
    workspace, database, _database_identity = _create_cleanup_workspace(tmp_path)

    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="cleanup could not be verified",
    ):
        backup_utility._cleanup_workspace(
            workspace,
            backup_utility._identity_from_stat(workspace.lstat()),
            {},
        )

    assert database.is_file()
    database.unlink()
    workspace.rmdir()


def test_workspace_identity_acquisition_failure_cleans_empty_workspace(
    tmp_path, monkeypatch
):
    original_identity = backup_utility._workspace_identity
    calls = 0

    def fail_once(workspace):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("synthetic identity acquisition failure")
        return original_identity(workspace)

    monkeypatch.setattr(backup_utility, "_workspace_identity", fail_once)
    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="workspace identity could not be acquired",
    ):
        backup_utility._create_workspace(tmp_path)

    assert calls == 2
    _assert_no_staging_workspaces(tmp_path)


def test_workspace_identity_recovery_preserves_unowned_artifact(
    tmp_path, monkeypatch
):
    original_identity = backup_utility._workspace_identity
    calls = 0
    marker = b"unowned synthetic artifact"
    artifacts = []

    def create_artifact_then_fail(workspace):
        nonlocal calls
        calls += 1
        if calls == 1:
            artifact = workspace / "unowned-marker"
            artifact.write_bytes(marker)
            artifacts.append(artifact)
            raise OSError("synthetic identity acquisition failure")
        return original_identity(workspace)

    monkeypatch.setattr(
        backup_utility,
        "_workspace_identity",
        create_artifact_then_fail,
    )
    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="workspace cleanup could not be verified",
    ):
        backup_utility._create_workspace(tmp_path)

    assert calls == 2
    assert artifacts[0].read_bytes() == marker
    workspace = artifacts[0].parent
    artifacts[0].unlink()
    workspace.rmdir()
    _assert_no_staging_workspaces(tmp_path)


def test_descriptor_cleanup_rejects_replaced_artifact(tmp_path, monkeypatch):
    if not backup_utility._supports_descriptor_relative_cleanup():
        pytest.skip("Descriptor-relative cleanup is unavailable on this platform.")

    workspace, database, database_identity = _create_cleanup_workspace(tmp_path)
    replacement = b"concurrently replaced synthetic artifact"
    original_stat = backup_utility.os.stat
    original_unlink = backup_utility.os.unlink
    original_open = backup_utility.os.open
    original_write = backup_utility.os.write
    original_close = backup_utility.os.close
    target_stat_calls = 0

    def replace_before_second_identity_check(path, *args, **kwargs):
        nonlocal target_stat_calls
        if path == database.name and kwargs.get("dir_fd") is not None:
            target_stat_calls += 1
            if target_stat_calls == 2:
                directory_fd = kwargs["dir_fd"]
                original_unlink(path, dir_fd=directory_fd)
                descriptor = original_open(
                    path,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    0o600,
                    dir_fd=directory_fd,
                )
                try:
                    original_write(descriptor, replacement)
                finally:
                    original_close(descriptor)
        return original_stat(path, *args, **kwargs)

    monkeypatch.setattr(backup_utility.os, "stat", replace_before_second_identity_check)
    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="cleanup could not be verified",
    ):
        backup_utility._cleanup_workspace(
            workspace,
            backup_utility._identity_from_stat(workspace.lstat()),
            {database.name: database_identity},
        )

    monkeypatch.setattr(backup_utility.os, "stat", original_stat)
    assert target_stat_calls == 2
    assert database.read_bytes() == replacement
    database.unlink()
    workspace.rmdir()


def test_fstat_failure_records_file_identity_for_safe_cleanup(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)

    def fail_fstat(_descriptor):
        raise OSError("synthetic fstat failure")

    monkeypatch.setattr(backup_utility.os, "fstat", fail_fstat)
    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="Backup operation failed",
    ):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_close_failure_keeps_file_identity_for_safe_cleanup(tmp_path, monkeypatch):
    source = tmp_path / "synthetic-source.db"
    destination = tmp_path / "backup.db"
    _create_synthetic_database(source)
    original_close = backup_utility.os.close

    def close_then_fail(descriptor):
        original_close(descriptor)
        raise OSError("synthetic close failure")

    monkeypatch.setattr(backup_utility.os, "close", close_then_fail)
    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="Staged database file could not be finalized",
    ):
        backup_utility.create_backup(
            source,
            destination,
            writers_stopped_confirmed=True,
        )

    assert not destination.exists()
    _assert_no_staging_workspaces(tmp_path)


def test_owned_destination_cleanup_refuses_unowned_file(tmp_path):
    destination = tmp_path / "synthetic-published-backup.db"
    marker = b"unowned synthetic destination"
    destination.write_bytes(marker)
    actual_identity = backup_utility._path_identity(destination)
    wrong_identity = (actual_identity[0], actual_identity[1] + 1)

    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="refused an unowned destination",
    ):
        backup_utility._cleanup_owned_destination(destination, wrong_identity)

    assert destination.read_bytes() == marker


def test_owned_destination_cleanup_preserves_replacement_after_identity_check(
    tmp_path, monkeypatch
):
    destination = tmp_path / "synthetic-published-backup.db"
    destination.write_bytes(b"owned synthetic destination")
    owned_identity = backup_utility._path_identity(destination)
    replacement = b"replacement synthetic destination"
    if backup_utility._supports_descriptor_relative_cleanup():
        original_stat = backup_utility.os.stat
        original_unlink = backup_utility.os.unlink
        original_open = backup_utility.os.open
        original_write = backup_utility.os.write
        original_close = backup_utility.os.close
        replaced = False

        def verify_then_replace(path, *args, **kwargs):
            nonlocal replaced
            metadata = original_stat(path, *args, **kwargs)
            if (
                path == destination.name
                and kwargs.get("dir_fd") is not None
                and not replaced
            ):
                replaced = True
                directory_fd = kwargs["dir_fd"]
                original_unlink(path, dir_fd=directory_fd)
                descriptor = original_open(
                    path,
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    0o600,
                    dir_fd=directory_fd,
                )
                try:
                    original_write(descriptor, replacement)
                finally:
                    original_close(descriptor)
            return metadata

        monkeypatch.setattr(backup_utility.os, "stat", verify_then_replace)
    else:
        original_same_identity = backup_utility._same_file_identity
        replaced = False

        def verify_then_replace(path, expected):
            nonlocal replaced
            matches = original_same_identity(path, expected)
            if path == destination and matches and not replaced:
                replaced = True
                destination.unlink()
                destination.write_bytes(replacement)
            return matches

        monkeypatch.setattr(
            backup_utility,
            "_same_file_identity",
            verify_then_replace,
        )

    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="preserved the destination",
    ):
        backup_utility._cleanup_owned_destination(destination, owned_identity)

    assert replaced
    assert destination.read_bytes() == replacement


def test_owned_destination_cleanup_preserves_matching_file(tmp_path):
    destination = tmp_path / "synthetic-published-backup.db"
    marker = b"owned synthetic destination"
    destination.write_bytes(marker)
    identity = backup_utility._path_identity(destination)

    with pytest.raises(
        backup_utility.BackupUtilityError,
        match="preserved the destination",
    ):
        backup_utility._cleanup_owned_destination(destination, identity)

    assert destination.read_bytes() == marker
