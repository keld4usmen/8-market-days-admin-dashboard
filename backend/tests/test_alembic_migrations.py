import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _run_alembic(database_url, *arguments):
    environ = os.environ.copy()
    environ["ENVIRONMENT"] = "development"
    environ["ADMIN_DATABASE_URL"] = database_url

    return subprocess.run(
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            "alembic.ini",
            *arguments,
        ],
        cwd=BACKEND_DIR,
        env=environ,
        capture_output=True,
        text=True,
        check=False,
    )


def test_initial_migration_creates_expected_schema_and_is_idempotent(tmp_path):
    database_path = tmp_path / "alembic-test.db"
    database_url = f"sqlite:///{database_path.as_posix()}"

    first_upgrade = _run_alembic(database_url, "upgrade", "head")
    assert first_upgrade.returncode == 0, first_upgrade.stderr

    second_upgrade = _run_alembic(database_url, "upgrade", "head")
    assert second_upgrade.returncode == 0, second_upgrade.stderr

    schema_check = _run_alembic(database_url, "check")
    assert schema_check.returncode == 0, schema_check.stdout + schema_check.stderr

    with sqlite3.connect(database_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {
            "admin_users",
            "admin_sessions",
            "login_attempts",
            "alembic_version",
        } <= tables

        user_columns = {
            row[1]: row
            for row in connection.execute("PRAGMA table_info(admin_users)")
        }
        assert user_columns["username"][2] == "VARCHAR(80)"
        assert user_columns["last_login_at"][3] == 0

        session_foreign_keys = list(
            connection.execute("PRAGMA foreign_key_list(admin_sessions)")
        )
        assert len(session_foreign_keys) == 1
        assert session_foreign_keys[0][2:7] == (
            "admin_users",
            "admin_id",
            "id",
            "NO ACTION",
            "CASCADE",
        )

        username_indexes = list(
            connection.execute("PRAGMA index_list(admin_users)")
        )
        assert any(
            index[2] == 1
            and list(
                connection.execute(
                    f"PRAGMA index_info('{index[1]}')"
                )
            )[0][2]
            == "username"
            for index in username_indexes
        )

        version = connection.execute(
            "SELECT version_num FROM alembic_version"
        ).fetchone()
        assert version == ("0001_admin_security",)


def test_init_db_refuses_to_create_production_schema(monkeypatch):
    BACKEND_DIR_STRING = str(BACKEND_DIR)
    if BACKEND_DIR_STRING not in sys.path:
        sys.path.insert(0, BACKEND_DIR_STRING)

    import init_db

    create_all_calls = []
    monkeypatch.setattr(init_db, "get_environment", lambda: "production")
    monkeypatch.setattr(
        init_db.Base.metadata,
        "create_all",
        lambda **kwargs: create_all_calls.append(kwargs),
    )

    with pytest.raises(RuntimeError, match="use Alembic migrations"):
        init_db.initialize_database()

    assert create_all_calls == []
