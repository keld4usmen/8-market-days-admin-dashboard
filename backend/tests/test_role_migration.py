from datetime import datetime, timezone
from pathlib import Path
import sys

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from auth import get_login_session_factory, router as auth_router
from database import Base, get_db
from migrate_roles import MigrationError, migrate_roles
from models import AdminSession, AdminUser
from security import hash_password


def make_database(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'role-migration-tests.db'}",
        connect_args={"check_same_thread": False},
    )
    testing_session = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )
    Base.metadata.create_all(bind=engine)
    return engine, testing_session


def add_admin(db, username, role, is_active=True):
    admin = AdminUser(
        username=username,
        full_name=f"{username} account",
        password_hash=hash_password("ValidPassword123"),
        role=role,
        is_active=is_active,
        must_change_password=False,
        created_at=datetime(2024, 1, 2, tzinfo=timezone.utc),
        updated_at=datetime(2024, 2, 3, tzinfo=timezone.utc),
        last_login_at=datetime(2024, 3, 4, tzinfo=timezone.utc),
    )
    db.add(admin)
    db.flush()
    return admin


def test_legacy_role_is_effective_moderator_without_persisting_change(tmp_path):
    _, testing_session = make_database(tmp_path)
    db = testing_session()
    try:
        admin = add_admin(db, "legacy", "Product Reviewer")
        db.commit()
        admin_id = admin.id
    finally:
        db.close()

    app = FastAPI()
    app.include_router(auth_router)

    def override_get_db():
        session = testing_session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_login_session_factory] = (
        lambda: testing_session
    )
    with TestClient(
        app,
        headers={"origin": "http://localhost:5173"},
    ) as client:
        login = client.post(
            "/api/auth/login",
            json={"username": "legacy", "password": "ValidPassword123"},
        )
        assert login.status_code == 200
        assert login.json()["admin"]["role"] == "Moderator"

        current_admin = client.get("/api/auth/me")
        assert current_admin.status_code == 200
        assert current_admin.json()["role"] == "Moderator"

    db = testing_session()
    try:
        persisted_admin = db.get(AdminUser, admin_id)
        assert persisted_admin is not None
        assert persisted_admin.role == "Product Reviewer"
    finally:
        db.close()


def test_dry_run_reports_projection_without_active_super_admin(tmp_path):
    _, testing_session = make_database(tmp_path)
    db = testing_session()
    try:
        add_admin(db, "legacy", "Product Reviewer")
        add_admin(db, "inactive-admin", "Super Admin", is_active=False)
        db.commit()

        report = migrate_roles(db, dry_run=True)

        assert report.mode == "dry-run"
        assert report.role_changes == 1
        assert report.role_counts_before["Product Reviewer"] == 1
        assert report.role_counts_after["Product Reviewer"] == 0
        assert report.role_counts_after["Moderator"] == 1
        assert report.total_admins == 2
        assert report.active_super_admins == 0
        assert db.query(AdminUser).filter(
            AdminUser.role == "Product Reviewer"
        ).count() == 1
    finally:
        db.close()


def test_apply_requires_active_super_admin_and_rolls_back(tmp_path):
    _, testing_session = make_database(tmp_path)
    db = testing_session()
    try:
        add_admin(db, "legacy", "Product Reviewer")
        add_admin(db, "inactive-admin", "Super Admin", is_active=False)
        db.commit()

        with pytest.raises(MigrationError, match="active Super Admin"):
            migrate_roles(db, dry_run=False)

        assert not db.in_transaction()
        assert db.query(AdminUser).filter(
            AdminUser.role == "Product Reviewer"
        ).count() == 1
    finally:
        db.close()


def test_apply_preserves_admin_fields_timestamps_sessions_and_reports_db(
    tmp_path,
):
    _, testing_session = make_database(tmp_path)
    db = testing_session()
    try:
        super_admin = add_admin(db, "super", "Super Admin")
        legacy = add_admin(db, "legacy", "Product Reviewer")
        session = AdminSession(
            admin_id=legacy.id,
            token_hash="legacy-session-token-hash",
            csrf_token_hash="legacy-csrf-token-hash",
            expires_at=datetime(2030, 1, 1, tzinfo=timezone.utc),
            created_at=datetime(2024, 4, 5, tzinfo=timezone.utc),
        )
        db.add(session)
        db.commit()
        legacy_id = legacy.id
        super_admin_id = super_admin.id

        before = {
            "username": legacy.username,
            "full_name": legacy.full_name,
            "password_hash": legacy.password_hash,
            "is_active": legacy.is_active,
            "must_change_password": legacy.must_change_password,
            "created_at": legacy.created_at,
            "updated_at": legacy.updated_at,
            "last_login_at": legacy.last_login_at,
        }

        report = migrate_roles(db, dry_run=False)

        db.expire_all()
        migrated = db.get(AdminUser, legacy_id)
        assert migrated is not None
        assert migrated.role == "Moderator"
        for field, expected_value in before.items():
            actual_value = getattr(migrated, field)
            if isinstance(expected_value, datetime):
                assert actual_value.replace(tzinfo=None) == (
                    expected_value.replace(tzinfo=None)
                )
            else:
                assert actual_value == expected_value
        persisted_session = db.query(AdminSession).one()
        assert persisted_session.id == session.id
        assert persisted_session.admin_id == legacy_id
        assert persisted_session.token_hash == "legacy-session-token-hash"
        assert persisted_session.csrf_token_hash == "legacy-csrf-token-hash"
        assert persisted_session.revoked_at is None
        persisted_super_admin = db.get(AdminUser, super_admin_id)
        assert persisted_super_admin is not None
        assert persisted_super_admin.role == "Super Admin"
        assert report.mode == "applied"
        assert report.role_changes == 1
        assert report.role_counts_before["Product Reviewer"] == 1
        assert report.role_counts_after["Product Reviewer"] == 0
        assert report.role_counts_after["Moderator"] == 1
        assert report.role_counts_after["Super Admin"] == 1
        assert report.total_admins == 2
        assert report.active_super_admins == 1
    finally:
        db.close()


def test_apply_database_failure_explicitly_rolls_back(tmp_path):
    engine, testing_session = make_database(tmp_path)
    db = testing_session()
    try:
        add_admin(db, "super", "Super Admin")
        add_admin(db, "legacy", "Product Reviewer")
        db.commit()

        with engine.begin() as connection:
            connection.execute(
                text(
                    "CREATE TRIGGER reject_role_update "
                    "BEFORE UPDATE OF role ON admin_users "
                    "WHEN NEW.role = 'Moderator' "
                    "BEGIN SELECT RAISE(ABORT, 'role update rejected'); END"
                )
            )

        with pytest.raises(IntegrityError, match="role update rejected"):
            migrate_roles(db, dry_run=False)

        assert not db.in_transaction()
        assert db.query(AdminUser).filter(
            AdminUser.role == "Product Reviewer"
        ).count() == 1
    finally:
        db.close()
        engine.dispose()
