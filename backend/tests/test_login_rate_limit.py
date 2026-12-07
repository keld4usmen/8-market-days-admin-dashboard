from datetime import timedelta
from pathlib import Path
import sys
import os
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, delete
from sqlalchemy.orm import sessionmaker
from starlette.requests import Request

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from auth import router as auth_router, utc_now
from database import Base, get_db
from models import AdminUser, LoginAttempt
from security import hash_password
from security import (
    get_environment,
    get_trusted_frontend_origins,
    normalize_origin,
    require_trusted_origin,
)
from auth import require_password_changed_csrf
from fastapi import HTTPException

os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("FRONTEND_ORIGINS", "http://localhost:5173")
os.environ.setdefault("ALLOW_MISSING_ORIGIN_HEADERS", "false")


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
    return TestClient(
        app,
        headers={"origin": "http://localhost:5173"},
    ), testing_session


def test_normal_login(tmp_path):
    client, _ = build_login_test_app(tmp_path)

    response = client.post(
        "/api/auth/login",
        json={"username": " Administrator ", "password": "ValidPassword123"},
    )

    assert response.status_code == 200
    assert "csrf_token" in response.json()


@pytest.mark.parametrize(
    "payload",
    [
        {"password": "ValidPassword123"},
        {"username": "administrator"},
        {"username": "", "password": "ValidPassword123"},
        {"username": "administrator", "password": ""},
        {"username": "u" * 81, "password": "ValidPassword123"},
        {"username": "administrator", "password": "p" * 1025},
        {
            "username": "administrator",
            "password": "ValidPassword123",
            "unexpected": True,
        },
    ],
)
def test_login_request_model_rejects_invalid_payloads(tmp_path, payload):
    client, _ = build_login_test_app(tmp_path)

    response = client.post("/api/auth/login", json=payload)

    assert response.status_code == 422


@pytest.mark.parametrize(
    "payload",
    [
        {"current_password": "ValidPassword123"},
        {"new_password": "AnotherValidPassword123"},
        {"current_password": "", "new_password": "AnotherValidPassword123"},
        {"current_password": "ValidPassword123", "new_password": ""},
        {"current_password": "c" * 1025, "new_password": "AnotherValidPassword123"},
        {"current_password": "ValidPassword123", "new_password": "n" * 1025},
        {
            "current_password": "ValidPassword123",
            "new_password": "AnotherValidPassword123",
            "unexpected": True,
        },
    ],
)
def test_change_password_request_model_rejects_invalid_payloads(
    tmp_path,
    payload,
):
    client, _ = build_login_test_app(tmp_path)
    login = client.post(
        "/api/auth/login",
        json={"username": "administrator", "password": "ValidPassword123"},
    )
    assert login.status_code == 200

    response = client.post(
        "/api/auth/change-password",
        headers={"X-CSRF-Token": login.json()["csrf_token"]},
        json=payload,
    )

    assert response.status_code == 422


def test_change_password_request_model_requires_minimum_new_password_length(
    tmp_path,
):
    client, _ = build_login_test_app(tmp_path)
    login = client.post(
        "/api/auth/login",
        json={"username": "administrator", "password": "ValidPassword123"},
    )
    assert login.status_code == 200

    response = client.post(
        "/api/auth/change-password",
        headers={"X-CSRF-Token": login.json()["csrf_token"]},
        json={
            "current_password": "ValidPassword123",
            "new_password": "short-pass",
        },
    )

    assert response.status_code == 422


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


def make_request(headers=None):
    raw_headers = [
        (name.lower().encode("ascii"), value.encode("ascii"))
        for name, value in (headers or {}).items()
    ]
    return Request({
        "type": "http",
        "method": "POST",
        "path": "/",
        "query_string": b"",
        "headers": raw_headers,
        "server": ("testserver", 80),
        "client": ("testclient", 1234),
    })


def test_exact_trusted_https_origin_in_production(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )
    monkeypatch.setenv("ALLOW_MISSING_ORIGIN_HEADERS", "false")

    require_trusted_origin(
        make_request({"origin": "https://admin.example.com"})
    )


def test_exact_trusted_localhost_origin_in_development(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "http://localhost:5173",
    )

    require_trusted_origin(
        make_request({"origin": "http://localhost:5173"})
    )


def test_untrusted_origin_rejected(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )

    try:
        require_trusted_origin(
            make_request({"origin": "https://evil.example.com"})
        )
        raise AssertionError("Untrusted origin was accepted")
    except HTTPException as exc:
        assert exc.status_code == 403


def test_null_and_malformed_origins_rejected(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )

    for origin in ("null", "not-an-origin", "https://"):
        try:
            require_trusted_origin(make_request({"origin": origin}))
            raise AssertionError("Malformed or null origin was accepted")
        except HTTPException as exc:
            assert exc.status_code == 403


def test_trusted_referer_without_origin(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )

    require_trusted_origin(make_request({
        "referer": "https://admin.example.com/dashboard/products",
    }))


def test_untrusted_referer_rejected(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )

    try:
        require_trusted_origin(make_request({
            "referer": "https://evil.example.com/dashboard",
        }))
        raise AssertionError("Untrusted referer was accepted")
    except HTTPException as exc:
        assert exc.status_code == 403


def test_missing_headers_rejected_in_production(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )
    monkeypatch.setenv("ALLOW_MISSING_ORIGIN_HEADERS", "true")

    try:
        require_trusted_origin(make_request())
        raise AssertionError("Missing headers were accepted in production")
    except HTTPException as exc:
        assert exc.status_code == 403


def test_missing_headers_development_only_setting(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "http://localhost:5173",
    )
    monkeypatch.setenv("ALLOW_MISSING_ORIGIN_HEADERS", "false")

    try:
        require_trusted_origin(make_request())
        raise AssertionError("Missing headers were accepted while explicitly disabled")
    except HTTPException as exc:
        assert exc.status_code == 403

    monkeypatch.setenv("ALLOW_MISSING_ORIGIN_HEADERS", "true")
    require_trusted_origin(make_request())


def test_login_trusted_and_untrusted_origins(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )
    monkeypatch.setenv("ALLOW_MISSING_ORIGIN_HEADERS", "false")

    client, _ = build_login_test_app(tmp_path)

    trusted = client.post(
        "/api/auth/login",
        headers={"origin": "https://admin.example.com"},
        json={"username": "administrator", "password": "ValidPassword123"},
    )
    assert trusted.status_code == 200

    untrusted = client.post(
        "/api/auth/login",
        headers={"origin": "https://evil.example.com"},
        json={"username": "missing", "password": "invalid"},
    )
    assert untrusted.status_code == 403


def test_csrf_mutation_with_trusted_and_invalid_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "http://localhost:5173",
    )
    client, _ = build_login_test_app(tmp_path)

    login = client.post(
        "/api/auth/login",
        headers={"origin": "http://localhost:5173"},
        json={"username": "administrator", "password": "ValidPassword123"},
    )
    csrf_token = login.json()["csrf_token"]

    missing_csrf = client.post(
        "/api/auth/change-password",
        headers={"origin": "http://localhost:5173"},
        json={
            "current_password": "ValidPassword123",
            "new_password": "AnotherValidPassword123",
        },
    )
    assert missing_csrf.status_code == 403

    invalid_csrf = client.post(
        "/api/auth/change-password",
        headers={
            "origin": "http://localhost:5173",
            "X-CSRF-Token": "invalid",
        },
        json={
            "current_password": "ValidPassword123",
            "new_password": "AnotherValidPassword123",
        },
    )
    assert invalid_csrf.status_code == 403

    valid_csrf = client.post(
        "/api/auth/change-password",
        headers={
            "origin": "http://localhost:5173",
            "X-CSRF-Token": csrf_token,
        },
        json={
            "current_password": "ValidPassword123",
            "new_password": "AnotherValidPassword123",
        },
    )
    assert valid_csrf.status_code == 200


def test_csrf_refresh_rejects_untrusted_origin(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "http://localhost:5173",
    )
    client, _ = build_login_test_app(tmp_path)

    login = client.post(
        "/api/auth/login",
        headers={"origin": "http://localhost:5173"},
        json={"username": "administrator", "password": "ValidPassword123"},
    )
    assert login.status_code == 200

    csrf = client.get(
        "/api/auth/csrf",
        headers={"origin": "https://evil.example.com"},
    )
    assert csrf.status_code == 403


def test_must_change_password_dependency_remains_effective():
    try:
        require_password_changed_csrf(
            SimpleNamespace(must_change_password=True)
        )
        raise AssertionError("Password-change restriction was bypassed")
    except HTTPException as exc:
        assert exc.status_code == 403


def test_invalid_environment_values_fail_safely(monkeypatch):
    for value in ("staging", "true", ""):
        monkeypatch.setenv("ENVIRONMENT", value)
        with pytest.raises(ValueError, match="ENVIRONMENT"):
            get_environment()


def test_environment_values_are_normalized(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", " Production ")
    assert get_environment() == "production"

    monkeypatch.setenv("ENVIRONMENT", "DEVELOPMENT")
    assert get_environment() == "development"


def test_environment_development_default(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    assert get_environment() == "development"


@pytest.mark.parametrize(
    "configured",
    [
        "https://",
        "ftp://admin.example.com",
        "https://admin.example.com/",
        "https://admin.example.com/path",
        "https://user@admin.example.com",
        "https://admin.example.com:invalid",
        "https://-admin.example.com",
    ],
)
def test_malformed_frontend_origins_rejected(monkeypatch, configured):
    monkeypatch.setenv("ENVIRONMENT", "development")
    monkeypatch.setenv("FRONTEND_ORIGINS", configured)

    with pytest.raises(ValueError, match="Malformed FRONTEND_ORIGINS"):
        get_trusted_frontend_origins()


def test_http_origins_rejected_in_production(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "http://localhost:5173",
    )

    with pytest.raises(ValueError, match="only HTTPS"):
        get_trusted_frontend_origins()


@pytest.mark.parametrize(
    "origin",
    [
        "https://admin.example.com/",
        "https://admin.example.com/dashboard",
        "https://admin.example.com?tab=products",
        "https://admin.example.com#section",
        "https://user@admin.example.com",
        "https://admin.example.com:invalid",
    ],
)
def test_origin_header_rejects_paths_queries_fragments_and_credentials(
    monkeypatch,
    origin,
):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )

    try:
        require_trusted_origin(make_request({"origin": origin}))
        raise AssertionError("Malformed Origin header was accepted")
    except HTTPException as exc:
        assert exc.status_code == 403


def test_origin_normalizes_default_ports(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )

    assert normalize_origin("https://ADMIN.EXAMPLE.COM:443") == (
        "https://admin.example.com"
    )
    require_trusted_origin(
        make_request({"origin": "https://ADMIN.EXAMPLE.COM:443"})
    )


@pytest.mark.parametrize(
    ("path", "body"),
    [
        (
            "/api/upload-image",
            {"files": {"file": ("pixel.png", b"file", "image/png")}},
        ),
        (
            "/api/products/update-image",
            {
                "json": {
                    "row_number": 2,
                    "image_url": "https://res.cloudinary.com/example/image/upload/test.png",
                }
            },
        ),
        (
            "/api/products/update-status",
            {
                "json": {
                    "product_id": "product-1",
                    "row_number": 2,
                    "product_name": "Test Product",
                    "decision": "approved",
                    "admin_notes": "",
                }
            },
        ),
    ],
)
def test_main_mutation_routes_reject_untrusted_origin(monkeypatch, path, body):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv(
        "FRONTEND_ORIGINS",
        "https://admin.example.com",
    )
    monkeypatch.setenv("ALLOW_MISSING_ORIGIN_HEADERS", "false")

    from main import app as main_app
    from auth import require_password_changed_csrf

    def allow_password_changed_admin():
        return SimpleNamespace(
            must_change_password=False,
            full_name="Test Administrator",
        )

    main_app.dependency_overrides[require_password_changed_csrf] = (
        allow_password_changed_admin
    )

    try:
        with TestClient(main_app) as client:
            response = client.post(
                path,
                headers={"origin": "https://evil.example.com"},
                **body,
            )
            assert response.status_code == 403
    finally:
        main_app.dependency_overrides.pop(
            require_password_changed_csrf,
            None,
        )
