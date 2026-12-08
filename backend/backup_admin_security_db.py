"""Create a verified SQLite backup without modifying the source database.

Stop all source writers first, especially in WAL mode. The confirmation flag
is an operator assertion. WAL and rollback-journal bytes are fingerprinted;
SHM contents are not, because read locks can change its transient metadata.
SHM existence and size are compared, so same-size SHM content changes are not
detected independently.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import sqlite3
import stat
import sys
import tempfile
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Sequence


EXPECTED_TABLES = frozenset({"admin_users", "admin_sessions", "login_attempts"})
SIDECAR_SUFFIXES = ("-journal", "-wal", "-shm")
REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
HASH_CHUNK_SIZE = 1024 * 1024
STAGING_PREFIX = ".admin-security-backup-"
STAGED_DATABASE_NAME = "verified.sqlite"
FILE_ALL_ACCESS = 0x001F01FF

FileIdentity = tuple[int, int]


class BackupUtilityError(Exception):
    """A safe, user-facing backup failure without filesystem details."""


class _SanitizedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        raise BackupUtilityError("Invalid command-line arguments.")


@dataclass(frozen=True)
class BackupResult:
    source_sha256_before: str
    source_sha256_after: str
    backup_sha256: str
    source_unchanged: bool
    sidecars_unchanged: bool
    backup_integrity: str
    tables_verified: tuple[str, ...]


def _resolve_paths(
    source_path: str | os.PathLike[str],
    destination_path: str | os.PathLike[str],
) -> tuple[Path, Path]:
    try:
        source_input = Path(source_path).expanduser()
        destination_input = Path(destination_path).expanduser()
        try:
            source = source_input.resolve(strict=True)
        except FileNotFoundError:
            raise BackupUtilityError(
                "Source database is missing or is not a regular file."
            ) from None
        destination = destination_input.resolve(strict=False)

        if not source.is_file():
            raise BackupUtilityError("Source database is missing or is not a regular file.")

        try:
            destination.relative_to(REPOSITORY_ROOT)
        except ValueError:
            pass
        else:
            raise BackupUtilityError(
                "Backup destination must be outside the repository and Docker build context."
            )

        if source == destination:
            raise BackupUtilityError("Source and backup destination must be different files.")

        if destination_input.exists() or destination_input.is_symlink():
            raise BackupUtilityError("Backup destination already exists.")
        if destination.exists() or destination.is_symlink():
            raise BackupUtilityError("Backup destination already exists.")
        if not destination.parent.is_dir():
            raise BackupUtilityError(
                "Backup destination parent must be an existing directory."
            )

        _ensure_destination_artifacts_absent(destination)
        return source, destination
    except BackupUtilityError:
        raise
    except (OSError, RuntimeError, TypeError, ValueError):
        raise BackupUtilityError("Source or destination path is invalid.") from None


def _destination_sidecars(destination: Path) -> tuple[Path, ...]:
    return tuple(Path(f"{destination}{suffix}") for suffix in SIDECAR_SUFFIXES)


def _ensure_destination_artifacts_absent(destination: Path) -> None:
    if destination.exists() or destination.is_symlink():
        raise BackupUtilityError("Backup destination already exists.")
    if any(path.exists() or path.is_symlink() for path in _destination_sidecars(destination)):
        raise BackupUtilityError("A file already exists beside the backup destination.")


def _identity_from_stat(metadata: os.stat_result) -> FileIdentity:
    return metadata.st_dev, metadata.st_ino


def _path_identity(path: Path) -> FileIdentity:
    metadata = path.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise BackupUtilityError("A backup artifact cannot be verified safely.")
    return _identity_from_stat(metadata)


def _same_file_identity(path: Path, expected: FileIdentity) -> bool:
    try:
        return _path_identity(path) == expected
    except (BackupUtilityError, OSError):
        return False


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as database_file:
        while True:
            chunk = database_file.read(HASH_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _snapshot_sidecars(
    source: Path,
) -> tuple[tuple[str, bool, int | None, str | None], ...]:
    states: list[tuple[str, bool, int | None, str | None]] = []
    for suffix in SIDECAR_SUFFIXES:
        sidecar = Path(f"{source}{suffix}")
        if sidecar.is_symlink():
            raise BackupUtilityError("A SQLite sidecar cannot be verified safely.")
        if not sidecar.exists():
            states.append((suffix, False, None, None))
            continue
        if not sidecar.is_file():
            raise BackupUtilityError("A SQLite sidecar cannot be verified safely.")
        metadata = sidecar.stat()
        digest = None if suffix == "-shm" else _sha256_file(sidecar)
        states.append((suffix, True, metadata.st_size, digest))
    return tuple(states)


def _readonly_connection(source: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True)


def _schema_signature(connection: sqlite3.Connection) -> tuple[tuple[object, ...], ...]:
    rows = connection.execute(
        """
        SELECT type, name, tbl_name, sql
        FROM sqlite_master
        WHERE name NOT LIKE 'sqlite_%'
        ORDER BY type, name
        """
    ).fetchall()
    return tuple(tuple(row) for row in rows)


def _verify_expected_tables(connection: sqlite3.Connection) -> tuple[str, ...]:
    tables = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    }
    if not EXPECTED_TABLES.issubset(tables):
        raise BackupUtilityError("The database does not contain all required tables.")
    return tuple(sorted(EXPECTED_TABLES))


def _verify_integrity(connection: sqlite3.Connection) -> None:
    results = connection.execute("PRAGMA integrity_check").fetchall()
    if len(results) != 1 or results[0][0] != "ok":
        raise BackupUtilityError("SQLite integrity verification failed.")


def _windows_acl_details(path: Path) -> tuple[str, tuple[tuple[int, int, int, str | None], ...]]:
    from ctypes import wintypes

    class AclSizeInformation(ctypes.Structure):
        _fields_ = [
            ("AceCount", wintypes.DWORD),
            ("AclBytesInUse", wintypes.DWORD),
            ("AclBytesFree", wintypes.DWORD),
        ]

    advapi32 = ctypes.WinDLL("Advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("Kernel32", use_last_error=True)
    pointer = ctypes.c_void_p

    get_named_security_info = advapi32.GetNamedSecurityInfoW
    get_named_security_info.argtypes = [
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(pointer),
        ctypes.POINTER(pointer),
        ctypes.POINTER(pointer),
        ctypes.POINTER(pointer),
        ctypes.POINTER(pointer),
    ]
    get_named_security_info.restype = wintypes.DWORD

    convert_sid = advapi32.ConvertSidToStringSidW
    convert_sid.argtypes = [pointer, ctypes.POINTER(pointer)]
    convert_sid.restype = wintypes.BOOL
    get_acl_information = advapi32.GetAclInformation
    get_acl_information.argtypes = [pointer, pointer, wintypes.DWORD, ctypes.c_int]
    get_acl_information.restype = wintypes.BOOL
    get_ace = advapi32.GetAce
    get_ace.argtypes = [pointer, wintypes.DWORD, ctypes.POINTER(pointer)]
    get_ace.restype = wintypes.BOOL
    local_free = kernel32.LocalFree
    local_free.argtypes = [pointer]
    local_free.restype = pointer

    def sid_to_string(sid: pointer) -> str:
        text_pointer = pointer()
        if not convert_sid(sid, ctypes.byref(text_pointer)):
            raise BackupUtilityError("Backup permissions could not be verified.")
        try:
            return ctypes.wstring_at(text_pointer.value)
        finally:
            local_free(text_pointer)

    owner_sid = pointer()
    dacl = pointer()
    security_descriptor = pointer()
    result = get_named_security_info(
        str(path),
        1,
        0x00000001 | 0x00000004,
        ctypes.byref(owner_sid),
        None,
        ctypes.byref(dacl),
        None,
        ctypes.byref(security_descriptor),
    )
    if result != 0 or not owner_sid.value or not dacl.value:
        raise BackupUtilityError("Backup permissions could not be verified.")

    try:
        acl_info = AclSizeInformation()
        if not get_acl_information(
            dacl,
            ctypes.byref(acl_info),
            ctypes.sizeof(acl_info),
            2,
        ):
            raise BackupUtilityError("Backup permissions could not be verified.")

        entries: list[tuple[int, int, int, str | None]] = []
        for index in range(acl_info.AceCount):
            ace = pointer()
            if not get_ace(dacl, index, ctypes.byref(ace)) or not ace.value:
                raise BackupUtilityError("Backup permissions could not be verified.")
            address = ace.value
            ace_type = ctypes.c_ubyte.from_address(address).value
            ace_flags = ctypes.c_ubyte.from_address(address + 1).value
            ace_size = ctypes.c_uint16.from_address(address + 2).value
            if ace_size < 8:
                raise BackupUtilityError("Backup permissions could not be verified.")
            access_mask = ctypes.c_uint32.from_address(address + 4).value
            ace_sid = pointer(address + 8) if ace_type == 0 else None
            ace_sid_text = sid_to_string(ace_sid) if ace_sid else None
            entries.append((ace_type, ace_flags, access_mask, ace_sid_text))

        return sid_to_string(owner_sid), tuple(entries)
    finally:
        local_free(security_descriptor)


def _set_windows_owner_acl(path: Path, owner_sid_text: str, *, is_directory: bool) -> None:
    from ctypes import wintypes

    class AclHeader(ctypes.Structure):
        _fields_ = [
            ("AclRevision", ctypes.c_ubyte),
            ("Sbz1", ctypes.c_ubyte),
            ("AclSize", wintypes.WORD),
            ("AceCount", wintypes.WORD),
            ("Sbz2", wintypes.WORD),
        ]

    advapi32 = ctypes.WinDLL("Advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("Kernel32", use_last_error=True)
    pointer = ctypes.c_void_p

    convert_string_sid = advapi32.ConvertStringSidToSidW
    convert_string_sid.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(pointer)]
    convert_string_sid.restype = wintypes.BOOL
    get_length_sid = advapi32.GetLengthSid
    get_length_sid.argtypes = [pointer]
    get_length_sid.restype = wintypes.DWORD
    initialize_acl = advapi32.InitializeAcl
    initialize_acl.argtypes = [pointer, wintypes.DWORD, wintypes.DWORD]
    initialize_acl.restype = wintypes.BOOL
    add_access_allowed_ace = advapi32.AddAccessAllowedAceEx
    add_access_allowed_ace.argtypes = [
        pointer,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        pointer,
    ]
    add_access_allowed_ace.restype = wintypes.BOOL
    set_named_security_info = advapi32.SetNamedSecurityInfoW
    set_named_security_info.argtypes = [
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        pointer,
        pointer,
        pointer,
        pointer,
    ]
    set_named_security_info.restype = wintypes.DWORD
    local_free = kernel32.LocalFree
    local_free.argtypes = [pointer]
    local_free.restype = pointer

    owner_sid = pointer()
    if not convert_string_sid(owner_sid_text, ctypes.byref(owner_sid)):
        raise BackupUtilityError("Restrictive backup permissions could not be applied.")

    try:
        sid_size = get_length_sid(owner_sid)
        acl_size = ctypes.sizeof(AclHeader) + 8 + sid_size
        acl_buffer = ctypes.create_string_buffer(acl_size)
        acl = ctypes.cast(acl_buffer, pointer)
        if not initialize_acl(acl, acl_size, 2):
            raise BackupUtilityError("Restrictive backup permissions could not be applied.")

        ace_flags = 0x03 if is_directory else 0
        if not add_access_allowed_ace(acl, 2, ace_flags, FILE_ALL_ACCESS, owner_sid):
            raise BackupUtilityError("Restrictive backup permissions could not be applied.")

        security_information = 0x00000004 | 0x80000000
        result = set_named_security_info(
            str(path),
            1,
            security_information,
            None,
            None,
            acl,
            None,
        )
        if result != 0:
            raise BackupUtilityError("Restrictive backup permissions could not be applied.")
    finally:
        local_free(owner_sid)


def _apply_restrictive_permissions(path: Path, *, is_directory: bool = False) -> None:
    expected_mode = 0o700 if is_directory else 0o600
    if os.name == "posix":
        os.chmod(path, expected_mode)
        if stat.S_IMODE(path.stat().st_mode) != expected_mode:
            raise BackupUtilityError("Restrictive backup permissions could not be verified.")
        return

    if os.name == "nt":
        try:
            owner_sid, _ = _windows_acl_details(path)
            _set_windows_owner_acl(path, owner_sid, is_directory=is_directory)
        except (OSError, AttributeError, ctypes.ArgumentError):
            raise BackupUtilityError(
                "Restrictive backup permissions could not be applied."
            ) from None

        verified_owner, entries = _windows_acl_details(path)
        expected_flags = 0x03 if is_directory else 0
        if (
            verified_owner != owner_sid
            or len(entries) != 1
            or entries[0] != (0, expected_flags, FILE_ALL_ACCESS, owner_sid)
        ):
            raise BackupUtilityError("Restrictive backup permissions could not be verified.")
        return

    raise BackupUtilityError("This platform cannot enforce restrictive backup permissions.")


def _create_exclusive_file(
    path: Path,
    artifact_identities: dict[str, FileIdentity],
) -> FileIdentity:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        identity = _identity_from_stat(os.fstat(descriptor))
        artifact_identities[path.name] = identity
    except BaseException as failure:
        if path.name not in artifact_identities:
            try:
                artifact_identities[path.name] = _path_identity(path)
            except (BackupUtilityError, OSError):
                pass
        try:
            os.close(descriptor)
        except OSError:
            if path.name not in artifact_identities:
                try:
                    artifact_identities[path.name] = _path_identity(path)
                except (BackupUtilityError, OSError):
                    pass
            if isinstance(failure, Exception):
                raise BackupUtilityError(
                    "Staged database file could not be finalized."
                ) from failure
            if hasattr(failure, "add_note"):
                failure.add_note("Staged database file could not be finalized.")
        raise

    try:
        os.close(descriptor)
    except OSError:
        if path.name not in artifact_identities:
            try:
                artifact_identities[path.name] = _path_identity(path)
            except (BackupUtilityError, OSError):
                pass
        raise BackupUtilityError("Staged database file could not be finalized.") from None
    return artifact_identities[path.name]


def _workspace_identity(workspace: Path) -> FileIdentity:
    metadata = workspace.lstat()
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        raise BackupUtilityError("Temporary backup workspace could not be verified.")
    return _identity_from_stat(metadata)


def _create_workspace(parent: Path) -> tuple[Path, FileIdentity]:
    workspace = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=parent))
    try:
        identity = _workspace_identity(workspace)
    except BaseException as failure:
        cleanup_failed = False
        try:
            # Retry identity acquisition before cleanup; never remove an
            # artifact unless the retry can establish the workspace identity.
            recovered_identity = _workspace_identity(workspace)
            _cleanup_workspace(workspace, recovered_identity, {})
        except Exception:
            cleanup_failed = True

        if not isinstance(failure, Exception):
            if cleanup_failed and hasattr(failure, "add_note"):
                failure.add_note("Temporary backup workspace cleanup could not be verified.")
            raise
        if cleanup_failed:
            raise BackupUtilityError(
                "Temporary backup workspace cleanup could not be verified."
            ) from None
        raise BackupUtilityError(
            "Temporary backup workspace identity could not be acquired."
        ) from None

    try:
        _apply_restrictive_permissions(workspace, is_directory=True)
        if any(workspace.iterdir()):
            raise BackupUtilityError("Temporary backup workspace was not empty.")
        return workspace, identity
    except BaseException as failure:
        cleanup_failure: BackupUtilityError | None = None
        try:
            _cleanup_workspace(workspace, identity, {})
        except BackupUtilityError as error:
            cleanup_failure = error
        if cleanup_failure is not None:
            if not isinstance(failure, Exception):
                if hasattr(failure, "add_note"):
                    failure.add_note(str(cleanup_failure))
                raise
            raise cleanup_failure from failure
        raise


def _supports_descriptor_relative_cleanup() -> bool:
    dir_fd_functions = getattr(os, "supports_dir_fd", set())
    fd_functions = getattr(os, "supports_fd", set())
    return (
        os.name == "posix"
        and all(function in dir_fd_functions for function in (os.open, os.stat, os.unlink, os.rmdir))
        and os.listdir in fd_functions
        and hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
    )


def _cleanup_workspace_descriptor_relative(
    workspace: Path,
    workspace_identity: FileIdentity,
    artifact_identities: dict[str, FileIdentity],
) -> None:
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_descriptor = os.open(workspace.parent, directory_flags)
    workspace_descriptor: int | None = None
    try:
        workspace_descriptor = os.open(
            workspace.name,
            directory_flags,
            dir_fd=parent_descriptor,
        )
        if _identity_from_stat(os.fstat(workspace_descriptor)) != workspace_identity:
            raise BackupUtilityError("Temporary backup cleanup could not be verified.")

        allowed_names = {STAGED_DATABASE_NAME}
        allowed_names.update(f"{STAGED_DATABASE_NAME}{suffix}" for suffix in SIDECAR_SUFFIXES)
        artifact_names = os.listdir(workspace_descriptor)
        artifacts_to_remove: list[tuple[str, FileIdentity]] = []
        for name in artifact_names:
            if name not in allowed_names:
                raise BackupUtilityError("Temporary backup cleanup refused an unknown artifact.")
            metadata = os.stat(name, dir_fd=workspace_descriptor, follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                raise BackupUtilityError("Temporary backup cleanup could not be verified.")
            identity = _identity_from_stat(metadata)
            recorded_identity = artifact_identities.get(name)
            if recorded_identity is None or identity != recorded_identity:
                raise BackupUtilityError("Temporary backup cleanup could not be verified.")
            artifacts_to_remove.append((name, recorded_identity))

        if set(os.listdir(workspace_descriptor)) != set(artifact_names):
            raise BackupUtilityError("Temporary backup cleanup could not be verified.")
        for name, recorded_identity in artifacts_to_remove:
            metadata = os.stat(name, dir_fd=workspace_descriptor, follow_symlinks=False)
            if (
                stat.S_ISLNK(metadata.st_mode)
                or not stat.S_ISREG(metadata.st_mode)
                or _identity_from_stat(metadata) != recorded_identity
            ):
                raise BackupUtilityError("Temporary backup cleanup could not be verified.")
            os.unlink(name, dir_fd=workspace_descriptor)

        if os.listdir(workspace_descriptor):
            raise BackupUtilityError("Temporary backup cleanup could not be verified.")
        parent_metadata = os.stat(
            workspace.name,
            dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        if (
            stat.S_ISLNK(parent_metadata.st_mode)
            or not stat.S_ISDIR(parent_metadata.st_mode)
            or _identity_from_stat(parent_metadata) != workspace_identity
        ):
            raise BackupUtilityError("Temporary backup cleanup could not be verified.")
        os.rmdir(workspace.name, dir_fd=parent_descriptor)
    finally:
        try:
            if workspace_descriptor is not None:
                os.close(workspace_descriptor)
        finally:
            os.close(parent_descriptor)


def _cleanup_workspace(
    workspace: Path,
    workspace_identity: FileIdentity,
    artifact_identities: dict[str, FileIdentity],
) -> None:
    """Clean owned artifacts; POSIX dir-fd operations narrow path races.

    Python has no portable unlink-if-inode-matches operation. Even with
    descriptor-relative POSIX cleanup, a same-directory replacement between
    the final identity check and unlink cannot be excluded. The path-based
    fallback, including Windows, has a wider check-to-unlink race window.
    """
    try:
        if _supports_descriptor_relative_cleanup():
            _cleanup_workspace_descriptor_relative(
                workspace,
                workspace_identity,
                artifact_identities,
            )
            return

        if _identity_from_stat(workspace.lstat()) != workspace_identity:
            raise BackupUtilityError("Temporary backup cleanup could not be verified.")

        allowed_names = {STAGED_DATABASE_NAME}
        allowed_names.update(f"{STAGED_DATABASE_NAME}{suffix}" for suffix in SIDECAR_SUFFIXES)
        artifacts_to_remove: list[tuple[Path, FileIdentity]] = []
        for artifact in workspace.iterdir():
            if artifact.name not in allowed_names:
                raise BackupUtilityError("Temporary backup cleanup refused an unknown artifact.")
            metadata = artifact.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                raise BackupUtilityError("Temporary backup cleanup could not be verified.")
            identity = _identity_from_stat(metadata)
            recorded_identity = artifact_identities.get(artifact.name)
            if recorded_identity is None or identity != recorded_identity:
                raise BackupUtilityError("Temporary backup cleanup could not be verified.")
            artifacts_to_remove.append((artifact, recorded_identity))

        if (
            _identity_from_stat(workspace.lstat()) != workspace_identity
            or {artifact.name for artifact in workspace.iterdir()}
            != {artifact.name for artifact, _ in artifacts_to_remove}
        ):
            raise BackupUtilityError("Temporary backup cleanup could not be verified.")
        for artifact, recorded_identity in artifacts_to_remove:
            if not _same_file_identity(artifact, recorded_identity):
                raise BackupUtilityError("Temporary backup cleanup could not be verified.")
            artifact.unlink()
        workspace.rmdir()
    except BackupUtilityError:
        raise
    except OSError:
        raise BackupUtilityError("Temporary backup cleanup failed.") from None


def _cleanup_owned_destination(destination: Path, identity: FileIdentity) -> None:
    """Verify the published file and preserve it when cleanup is requested.

    Neither the POSIX nor Windows APIs used here provide atomic
    identity-conditional deletion. The destination is therefore never unlinked:
    if it still matches, cleanup reports that it was preserved; if it does not,
    cleanup refuses the unowned path.
    """
    try:
        if _supports_descriptor_relative_cleanup():
            _cleanup_owned_destination_descriptor_relative(destination, identity)
            return

        if not destination.exists() and not destination.is_symlink():
            return
        if not _same_file_identity(destination, identity):
            raise BackupUtilityError("Backup cleanup refused an unowned destination.")
        raise BackupUtilityError(
            "Backup cleanup preserved the destination; identity-conditional deletion is unavailable."
        )
    except BackupUtilityError:
        raise
    except OSError:
        raise BackupUtilityError("Backup cleanup failed.") from None


def _cleanup_owned_destination_descriptor_relative(
    destination: Path,
    identity: FileIdentity,
) -> None:
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_descriptor = os.open(destination.parent, directory_flags)
    try:
        try:
            metadata = os.stat(
                destination.name,
                dir_fd=parent_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            return
        if (
            stat.S_ISLNK(metadata.st_mode)
            or not stat.S_ISREG(metadata.st_mode)
            or _identity_from_stat(metadata) != identity
        ):
            raise BackupUtilityError("Backup cleanup refused an unowned destination.")
        raise BackupUtilityError(
            "Backup cleanup preserved the destination; identity-conditional deletion is unavailable."
        )
    finally:
        os.close(parent_descriptor)


def _copy_database(
    source_connection: sqlite3.Connection,
    destination_connection: sqlite3.Connection,
) -> None:
    source_connection.backup(destination_connection)


def _normalize_backup_journal_mode(connection: sqlite3.Connection) -> None:
    mode_row = connection.execute("PRAGMA journal_mode").fetchone()
    if not mode_row:
        raise BackupUtilityError("Backup journal mode could not be verified.")
    if str(mode_row[0]).lower() == "wal":
        checkpoint = connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if not checkpoint or checkpoint[0] != 0:
            raise BackupUtilityError("Backup WAL checkpoint failed.")
    result = connection.execute("PRAGMA journal_mode=DELETE").fetchone()
    if not result or str(result[0]).lower() != "delete":
        raise BackupUtilityError("Backup journal mode could not be normalized.")


def _ensure_staged_sidecars_absent(database: Path) -> None:
    if any(
        Path(f"{database}{suffix}").exists()
        or Path(f"{database}{suffix}").is_symlink()
        for suffix in SIDECAR_SUFFIXES
    ):
        raise BackupUtilityError("Backup sidecars remained after verification.")


def create_backup(
    source_path: str | os.PathLike[str],
    destination_path: str | os.PathLike[str],
    *,
    writers_stopped_confirmed: bool = False,
) -> BackupResult:
    """Create and verify a standalone backup, then publish it atomically."""
    source, destination = _resolve_paths(source_path, destination_path)
    if not writers_stopped_confirmed:
        raise BackupUtilityError(
            "Confirm that all processes capable of writing to the source are stopped."
        )

    workspace: Path | None = None
    workspace_identity: FileIdentity | None = None
    database_identity: FileIdentity | None = None
    artifact_identities: dict[str, FileIdentity] = {}
    published_identity: FileIdentity | None = None
    try:
        source_sha256_before = _sha256_file(source)
        sidecars_before = _snapshot_sidecars(source)
        workspace, workspace_identity = _create_workspace(destination.parent)
        staged_database = workspace / STAGED_DATABASE_NAME
        database_identity = _create_exclusive_file(staged_database, artifact_identities)
        _apply_restrictive_permissions(staged_database)

        with closing(_readonly_connection(source)) as source_connection:
            source_connection.execute("PRAGMA query_only = ON")
            _verify_integrity(source_connection)
            tables_verified = _verify_expected_tables(source_connection)
            source_schema = _schema_signature(source_connection)

            with closing(sqlite3.connect(staged_database)) as backup_connection:
                _copy_database(source_connection, backup_connection)
                _normalize_backup_journal_mode(backup_connection)
                _verify_integrity(backup_connection)
                _verify_expected_tables(backup_connection)
                if _schema_signature(backup_connection) != source_schema:
                    raise BackupUtilityError("Backup schema does not match the source schema.")

        _ensure_staged_sidecars_absent(staged_database)
        _apply_restrictive_permissions(staged_database)
        backup_sha256 = _sha256_file(staged_database)
        source_sha256_after = _sha256_file(source)
        sidecars_after = _snapshot_sidecars(source)
        source_unchanged = source_sha256_before == source_sha256_after
        sidecars_unchanged = sidecars_before == sidecars_after
        if not source_unchanged or not sidecars_unchanged:
            raise BackupUtilityError(
                "Source database or SQLite sidecars changed during backup."
            )

        _ensure_destination_artifacts_absent(destination)
        os.link(staged_database, destination)
        published_identity = database_identity
        if not _same_file_identity(destination, published_identity):
            raise BackupUtilityError("Published backup identity could not be verified.")
        _ensure_destination_artifacts_absent_after_link(destination)
        _apply_restrictive_permissions(destination)

        _cleanup_workspace(workspace, workspace_identity, artifact_identities)
        workspace = None
        return BackupResult(
            source_sha256_before=source_sha256_before,
            source_sha256_after=source_sha256_after,
            backup_sha256=backup_sha256,
            source_unchanged=source_unchanged,
            sidecars_unchanged=sidecars_unchanged,
            backup_integrity="ok",
            tables_verified=tables_verified,
        )
    except BaseException as failure:
        cleanup_failure: BackupUtilityError | None = None
        if workspace is not None and workspace_identity is not None:
            try:
                _cleanup_workspace(workspace, workspace_identity, artifact_identities)
            except BackupUtilityError as error:
                cleanup_failure = error

        if published_identity is not None:
            try:
                _cleanup_owned_destination(destination, published_identity)
            except BackupUtilityError as error:
                cleanup_failure = cleanup_failure or error

        if not isinstance(failure, Exception):
            if cleanup_failure is not None and hasattr(failure, "add_note"):
                failure.add_note(str(cleanup_failure))
            raise
        if cleanup_failure is not None:
            raise cleanup_failure from failure
        if isinstance(failure, BackupUtilityError):
            raise
        raise BackupUtilityError(
            "Backup operation failed; no verified backup was produced."
        ) from None


def _ensure_destination_artifacts_absent_after_link(destination: Path) -> None:
    if any(path.exists() or path.is_symlink() for path in _destination_sidecars(destination)):
        raise BackupUtilityError("A destination sidecar appeared during backup publication.")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _SanitizedArgumentParser(
        description=(
            "Create a verified SQLite backup. Stop every source writer first, "
            "including processes that can change WAL or journal sidecars."
        )
    )
    parser.add_argument("source", help="Explicit path to the SQLite source database.")
    parser.add_argument("destination", help="Explicit path for a new backup outside the repository.")
    parser.add_argument(
        "--confirm-writers-stopped",
        action="store_true",
        help="Confirm that all processes capable of writing to the source have been stopped.",
    )
    try:
        arguments = parser.parse_args(argv)
        result = create_backup(
            arguments.source,
            arguments.destination,
            writers_stopped_confirmed=arguments.confirm_writers_stopped,
        )
    except BackupUtilityError as error:
        print(f"Backup failed: {error}", file=sys.stderr)
        return 1

    print(json.dumps(asdict(result), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
