from datetime import timedelta
from pathlib import Path
import sys

from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from auth import router as auth_router, utc_now
from database import Base, get_db
from models import AdminUser, LoginAttempt
from security import hash_password


def build_login_test_app(tmp_path):
    test_engine = create_engine(
        f"sqlite:///{tmp_path / 'login-tests.db'}",
        connect_args={"check_same_thread": False},
    )
    testing_session = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )
    Base.metadata.create_all(bind=test_engine)

    db = testing_session()
    db.add(
        AdminUser(
            username="administrator",
            full_name="Test Administrator",
            password_hash=hash_password("ValidPassword123"),
            role="Super Admin",
            is_active=True,
            must_change_password=False,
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
    return TestClient(app), testing_session


def test_normal_login(tmp_path):
    client, _ = build_login_test_app(tmp_path)

    response = client.post(
        "/api/auth/login",
        json={"username": " Administrator ", "password": "ValidPassword123"},
    )

    assert response.status_code == 200
    assert "csrf_token" in response.json()


def test_failed_login_uses_generic_response(tmp_path):
    client, _ = build_login_test_app(tmp_path)

    response = client.post(
        "/api/auth/login",
        json={"username": "missing-admin", "password": "invalid"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password."


def test_username_threshold_returns_429(tmp_path):
    client, testing_session = build_login_test_app(tmp_path)

    for _ in range(5):
        response = client.post(
            "/api/auth/login",
            json={"username": "administrator", "password": "invalid"},
        )

    assert response.status_code == 429
    assert "Retry-After" in response.headers

    db = testing_session()
    try:
        assert db.query(LoginAttempt).filter(
            LoginAttempt.username == "administrator"
        ).count() == 5
    finally:
        db.close()


def test_ip_threshold_returns_429_across_usernames(tmp_path):
    client, _ = build_login_test_app(tmp_path)

    for attempt in range(5):
        response = client.post(
            "/api/auth/login",
            json={"username": f"missing-{attempt}", "password": "invalid"},
        )

    assert response.status_code == 429
    assert "Retry-After" in response.headers


def test_failed_attempt_expiry_allows_login_again(tmp_path):
    client, testing_session = build_login_test_app(tmp_path)
    db = testing_session()
    try:
        db.execute(delete(LoginAttempt))
        db.add_all(
            [
                LoginAttempt(
                    username="administrator",
                    ip_address="testclient",
                    attempted_at=utc_now() - timedelta(minutes=16),
                )
                for _ in range(5)
            ]
        )
        db.commit()
    finally:
        db.close()

    response = client.post(
        "/api/auth/login",
        json={"username": "administrator", "password": "invalid"},
    )

    assert response.status_code == 401


def test_successful_login_clears_only_authenticated_username(tmp_path):
    client, testing_session = build_login_test_app(tmp_path)
    db = testing_session()
    try:
        db.add_all(
            [
                LoginAttempt(
                    username="administrator",
                    ip_address="testclient",
                    attempted_at=utc_now(),
                )
                for _ in range(2)
            ]
            + [
                LoginAttempt(
                    username="another-user",
                    ip_address="testclient",
                    attempted_at=utc_now(),
                )
                for _ in range(2)
            ]
        )
        db.commit()
    finally:
        db.close()

    success = client.post(
        "/api/auth/login",
        json={"username": "administrator", "password": "ValidPassword123"},
    )
    assert success.status_code == 200

    db = testing_session()
    try:
        assert db.query(LoginAttempt).filter(
            LoginAttempt.username == "administrator"
        ).count() == 0
        assert db.query(LoginAttempt).filter(
            LoginAttempt.username == "another-user"
        ).count() == 2
    finally:
        db.close()


def test_ip_rate_limit_remains_after_successful_login(tmp_path):
    client, _ = build_login_test_app(tmp_path)

    for attempt in range(4):
        response = client.post(
            "/api/auth/login",
            json={"username": f"other-user-{attempt}", "password": "invalid"},
        )
        assert response.status_code == 401

    success = client.post(
        "/api/auth/login",
        json={"username": "administrator", "password": "ValidPassword123"},
    )
    assert success.status_code == 200

    blocked = client.post(
        "/api/auth/login",
        json={"username": "yet-another-user", "password": "invalid"},
    )

    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
