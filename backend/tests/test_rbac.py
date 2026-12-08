from pathlib import Path
import sys

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from auth import get_login_session_factory, router as auth_router
from database import Base, get_db
from models import AdminUser
from rbac import (
    ADMIN,
    APPROVE_REJECT_PRODUCTS,
    CANONICAL_ROLES,
    LEGACY_MODERATOR_ROLE,
    MANAGE_ADMINISTRATORS,
    MODERATOR,
    ROLE_PERMISSIONS,
    SUPER_ADMIN,
    UPLOAD_REPLACE_PRODUCT_IMAGES,
    VIEW_AUDIT_RECORDS,
    VIEWER,
    has_permission,
    normalize_role,
    require_admin_management,
    require_audit_view,
    require_product_decisions,
    require_product_image_management,
)
from security import hash_password


@pytest.mark.parametrize(
    ("role", "permissions"),
    [
        (
            SUPER_ADMIN,
            {
                VIEW_AUDIT_RECORDS,
                APPROVE_REJECT_PRODUCTS,
                UPLOAD_REPLACE_PRODUCT_IMAGES,
                MANAGE_ADMINISTRATORS,
            },
        ),
        (
            ADMIN,
            {
                VIEW_AUDIT_RECORDS,
                APPROVE_REJECT_PRODUCTS,
                UPLOAD_REPLACE_PRODUCT_IMAGES,
            },
        ),
        (
            MODERATOR,
            {
                APPROVE_REJECT_PRODUCTS,
                UPLOAD_REPLACE_PRODUCT_IMAGES,
            },
        ),
        (VIEWER, set()),
    ],
)
def test_canonical_roles_and_permissions(role, permissions):
    assert role in CANONICAL_ROLES
    assert normalize_role(role) == role
    assert ROLE_PERMISSIONS[role] == permissions


@pytest.mark.parametrize(
    ("permission", "expected"),
    [
        (APPROVE_REJECT_PRODUCTS, True),
        (UPLOAD_REPLACE_PRODUCT_IMAGES, True),
        (VIEW_AUDIT_RECORDS, False),
        (MANAGE_ADMINISTRATORS, False),
    ],
)
def test_moderator_permissions(permission, expected):
    assert has_permission(MODERATOR, permission) is expected


def test_legacy_role_normalizes_to_moderator():
    assert normalize_role(LEGACY_MODERATOR_ROLE) == MODERATOR
    assert has_permission(LEGACY_MODERATOR_ROLE, APPROVE_REJECT_PRODUCTS)
    assert not has_permission(LEGACY_MODERATOR_ROLE, MANAGE_ADMINISTRATORS)


@pytest.mark.parametrize(
    ("role", "expected"),
    [(" moderator ", MODERATOR), ("viewer", VIEWER), ("ADMIN", ADMIN)],
)
def test_role_normalization_uses_canonical_values(role, expected):
    assert normalize_role(role) == expected


@pytest.mark.parametrize("role", [None, "", " ", "Owner", "Product Reviewer 2", 7])
def test_unknown_roles_fail_closed(role):
    assert normalize_role(role) is None
    assert not has_permission(role, APPROVE_REJECT_PRODUCTS)


@pytest.mark.parametrize(
    "dependency",
    [
        require_audit_view,
        require_product_decisions,
        require_product_image_management,
        require_admin_management,
    ],
)
def test_permission_dependencies_reject_unknown_roles(dependency):
    with pytest.raises(HTTPException) as exc_info:
        dependency(admin=AdminUser(role="Owner"))

    assert exc_info.value.status_code == 403


def test_login_rejects_unknown_role(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'unknown-role-tests.db'}",
        connect_args={"check_same_thread": False},
    )
    testing_session = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )
    Base.metadata.create_all(bind=engine)

    db = testing_session()
    db.add(
        AdminUser(
            username="unsupported",
            full_name="Unsupported Role",
            password_hash=hash_password("ValidPassword123"),
            role="Owner",
            is_active=True,
        )
    )
    db.commit()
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
        response = client.post(
            "/api/auth/login",
            json={
                "username": "unsupported",
                "password": "ValidPassword123",
            },
        )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password."
    engine.dispose()


def test_existing_session_rejects_newly_unsupported_role(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'session-role-tests.db'}",
        connect_args={"check_same_thread": False},
    )
    testing_session = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=engine,
    )
    Base.metadata.create_all(bind=engine)
    db = testing_session()
    db.add(
        AdminUser(
            username="session-user",
            full_name="Session User",
            password_hash=hash_password("ValidPassword123"),
            role=MODERATOR,
            is_active=True,
        )
    )
    db.commit()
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
            json={
                "username": "session-user",
                "password": "ValidPassword123",
            },
        )
        assert login.status_code == 200
        token = client.cookies.get("admin_session")

        db = testing_session()
        admin = db.scalar(
            select(AdminUser).where(AdminUser.username == "session-user")
        )
        assert admin is not None
        admin.role = "Owner"
        db.commit()
        db.close()

        response = client.get("/api/auth/me")

    assert token
    assert response.status_code == 401
    engine.dispose()


def test_new_admin_defaults_to_viewer(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'viewer-default-tests.db'}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=engine)
    testing_session = sessionmaker(bind=engine)
    db = testing_session()
    try:
        admin = AdminUser(
            username="new-viewer",
            full_name="New Viewer",
            password_hash=hash_password("ValidPassword123"),
        )
        db.add(admin)
        db.flush()

        assert admin.role == VIEWER
    finally:
        db.close()
        engine.dispose()
