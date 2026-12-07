import os
from pathlib import Path
import sys
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("FRONTEND_ORIGINS", "http://localhost:5173")
os.environ.setdefault("ALLOW_MISSING_ORIGIN_HEADERS", "false")

import main
import rate_limiting


def test_development_without_redis_credentials_disables_client():
    client = rate_limiting.create_redis_client(
        "development",
        environ={},
    )

    assert client is None


def test_production_without_redis_credentials_fails_safely():
    with pytest.raises(RuntimeError, match="required in production") as error:
        rate_limiting.create_redis_client(
            "production",
            environ={},
        )

    assert "UPSTASH_REDIS_REST_URL" in str(error.value)
    assert "UPSTASH_REDIS_REST_TOKEN" in str(error.value)


@pytest.mark.parametrize(
    "environ",
    [
        {"UPSTASH_REDIS_REST_URL": "https://example.upstash.io"},
        {"UPSTASH_REDIS_REST_TOKEN": "test-token"},
    ],
    ids=["url-only", "token-only"],
)
def test_partial_redis_configuration_fails(environ):
    with pytest.raises(RuntimeError, match="Configure both"):
        rate_limiting.create_redis_client(
            "development",
            environ=environ,
        )


def test_valid_redis_configuration_creates_async_client(monkeypatch):
    constructor_calls = []

    class MockRedis:
        def __init__(self, **kwargs):
            constructor_calls.append(kwargs)

    monkeypatch.setattr(rate_limiting, "Redis", MockRedis)

    client = rate_limiting.create_redis_client(
        "production",
        environ={
            "UPSTASH_REDIS_REST_URL": "https://example.upstash.io",
            "UPSTASH_REDIS_REST_TOKEN": "test-token",
        },
    )

    assert isinstance(client, MockRedis)
    assert constructor_calls == [
        {
            "url": "https://example.upstash.io",
            "token": "test-token",
            "allow_telemetry": False,
        }
    ]


def test_invalid_redis_url_is_rejected_without_echoing_configuration():
    with pytest.raises(RuntimeError, match="valid HTTPS endpoint") as error:
        rate_limiting.create_redis_client(
            "production",
            environ={
                "UPSTASH_REDIS_REST_URL": "http://example.upstash.io",
                "UPSTASH_REDIS_REST_TOKEN": "test-token",
            },
        )

    assert "test-token" not in str(error.value)


def test_lifespan_initializes_database_and_closes_redis_client(monkeypatch):
    initialized_database = []
    redis_client = type("MockRedis", (), {"close": AsyncMock()})()
    monkeypatch.setattr(
        main,
        "initialize_security_database",
        lambda: initialized_database.append(True),
    )
    monkeypatch.setattr(main, "get_environment", lambda: "production")
    monkeypatch.setattr(
        main,
        "create_redis_client",
        lambda environment: redis_client,
    )

    with TestClient(main.app):
        assert initialized_database == [True]
        assert main.app.state.redis_client is redis_client

    redis_client.close.assert_awaited_once_with()
    assert main.app.state.redis_client is None


def test_lifespan_supports_development_without_redis(monkeypatch):
    initialized_database = []
    monkeypatch.setattr(
        main,
        "initialize_security_database",
        lambda: initialized_database.append(True),
    )
    monkeypatch.setattr(main, "get_environment", lambda: "development")
    monkeypatch.setattr(
        main,
        "create_redis_client",
        lambda environment: None,
    )

    with TestClient(main.app):
        assert initialized_database == [True]
        assert main.app.state.redis_client is None

    assert main.app.state.redis_client is None


def test_production_configuration_failure_keeps_database_startup_and_state_safe(
    monkeypatch,
):
    initialized_database = []
    monkeypatch.setattr(
        main,
        "initialize_security_database",
        lambda: initialized_database.append(True),
    )
    monkeypatch.setattr(main, "get_environment", lambda: "production")
    monkeypatch.setattr(
        main,
        "create_redis_client",
        lambda environment: rate_limiting.create_redis_client(
            environment,
            environ={},
        ),
    )

    with pytest.raises(RuntimeError, match="required in production"):
        with TestClient(main.app):
            pass

    assert initialized_database == [True]
    assert main.app.state.redis_client is None


def test_database_startup_failure_does_not_initialize_redis(monkeypatch):
    redis_initializations = []

    def fail_database_startup():
        raise RuntimeError("database startup failed")

    def create_redis(environment):
        redis_initializations.append(environment)

    monkeypatch.setattr(main, "initialize_security_database", fail_database_startup)
    monkeypatch.setattr(main, "get_environment", lambda: "production")
    monkeypatch.setattr(main, "create_redis_client", create_redis)

    with pytest.raises(RuntimeError, match="database startup failed"):
        with TestClient(main.app):
            pass

    assert not redis_initializations
