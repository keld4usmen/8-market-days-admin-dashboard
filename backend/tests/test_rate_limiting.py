import asyncio
import os
from pathlib import Path
import sys
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("FRONTEND_ORIGINS", "http://localhost:5173")
os.environ.setdefault("ALLOW_MISSING_ORIGIN_HEADERS", "false")

import main
import rate_limiting
from redis_test_helpers import AtomicFakeRedis


class FakeRevisionResult:
    def __init__(self, revisions):
        self.revisions = revisions

    def scalars(self):
        return self

    def all(self):
        return self.revisions


class FakeRevisionConnection:
    def __init__(self, revisions, statements):
        self.revisions = revisions
        self.statements = statements

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def execute(self, statement):
        self.statements.append(str(statement))
        return FakeRevisionResult(self.revisions)


class FakeRevisionEngine:
    def __init__(self, revisions=None, connection_error=None):
        self.revisions = revisions or []
        self.connection_error = connection_error
        self.statements = []

    def connect(self):
        if self.connection_error is not None:
            raise self.connection_error
        return FakeRevisionConnection(self.revisions, self.statements)


class FakeRevisionInspector:
    def __init__(self, table_exists):
        self.table_exists = table_exists
        self.table_checks = []

    def has_table(self, table_name):
        self.table_checks.append(table_name)
        return self.table_exists


def configure_production_revision_check(
    monkeypatch,
    *,
    table_exists=True,
    revisions=None,
    connection_error=None,
):
    engine = FakeRevisionEngine(
        revisions=revisions,
        connection_error=connection_error,
    )
    inspector = FakeRevisionInspector(table_exists)

    monkeypatch.setattr(main, "engine", engine)
    monkeypatch.setattr(main, "inspect", lambda connection: inspector)
    monkeypatch.setattr(main, "get_environment", lambda: "production")
    monkeypatch.setattr(
        main,
        "initialize_security_database",
        lambda: pytest.fail("Production startup must not create the schema."),
    )

    return engine, inspector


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
            "RATE_LIMIT_HMAC_SECRET": "x" * 32,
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
                "RATE_LIMIT_HMAC_SECRET": "x" * 32,
            },
        )

    assert "test-token" not in str(error.value)


def test_production_lifespan_skips_schema_creation_and_closes_redis_client(
    monkeypatch,
):
    engine, inspector = configure_production_revision_check(
        monkeypatch,
        revisions=["0001_admin_security"],
    )
    redis_client = type("MockRedis", (), {"close": AsyncMock()})()
    monkeypatch.setattr(
        main,
        "get_rate_limit_hmac_secret",
        lambda: b"x" * 32,
    )
    monkeypatch.setattr(
        main,
        "create_redis_client",
        lambda environment: redis_client,
    )

    with TestClient(main.app):
        assert main.app.state.redis_client is redis_client

    redis_client.close.assert_awaited_once_with()
    assert main.app.state.redis_client is None
    assert main.app.state.rate_limit_hmac_secret is None
    assert inspector.table_checks == ["alembic_version"]
    assert engine.statements == [
        "SELECT version_num FROM alembic_version"
    ]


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


def test_production_configuration_failure_skips_schema_creation_and_keeps_state_safe(
    monkeypatch,
):
    engine, _ = configure_production_revision_check(
        monkeypatch,
        revisions=["0001_admin_security"],
    )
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

    assert engine.statements == [
        "SELECT version_num FROM alembic_version"
    ]
    assert main.app.state.redis_client is None


@pytest.mark.parametrize(
    ("table_exists", "revisions", "message"),
    [
        (False, [], "missing the Alembic revision table"),
        (True, [], "no recorded Alembic revision"),
        (True, ["unexpected_revision"], "revision is unsupported"),
        (
            True,
            ["0001_admin_security", "unexpected_revision"],
            "unexpected number of Alembic revisions",
        ),
    ],
)
def test_production_startup_rejects_invalid_migration_state(
    monkeypatch,
    table_exists,
    revisions,
    message,
):
    engine, inspector = configure_production_revision_check(
        monkeypatch,
        table_exists=table_exists,
        revisions=revisions,
    )
    monkeypatch.setattr(main, "create_redis_client", lambda environment: None)

    with pytest.raises(RuntimeError, match=message):
        with TestClient(main.app):
            pass

    assert inspector.table_checks == ["alembic_version"]
    if table_exists:
        assert engine.statements == [
            "SELECT version_num FROM alembic_version"
        ]
    else:
        assert engine.statements == []
    assert main.app.state.redis_client is None


def test_production_startup_fails_generically_when_database_is_unreachable(
    monkeypatch,
):
    connection_error = SQLAlchemyError(
        "postgresql://user:password@example.invalid/admin"
    )
    engine, inspector = configure_production_revision_check(
        monkeypatch,
        connection_error=connection_error,
    )
    monkeypatch.setattr(main, "create_redis_client", lambda environment: None)

    with pytest.raises(
        RuntimeError,
        match="Unable to verify the production database migration revision",
    ) as error:
        with TestClient(main.app):
            pass

    assert "password" not in str(error.value)
    assert "example.invalid" not in str(error.value)
    assert inspector.table_checks == []
    assert engine.statements == []
    assert main.app.state.redis_client is None


def test_hmac_startup_failure_closes_initialized_redis_client(monkeypatch):
    redis_client = type("MockRedis", (), {"close": AsyncMock()})()

    def fail_secret_validation():
        raise RuntimeError("HMAC configuration is invalid")

    configure_production_revision_check(
        monkeypatch,
        revisions=["0001_admin_security"],
    )
    monkeypatch.setattr(
        main,
        "create_redis_client",
        lambda environment: redis_client,
    )
    monkeypatch.setattr(
        main,
        "get_rate_limit_hmac_secret",
        fail_secret_validation,
    )

    with pytest.raises(RuntimeError, match="HMAC configuration is invalid"):
        with TestClient(main.app):
            pass

    redis_client.close.assert_awaited_once_with()
    assert main.app.state.redis_client is None
    assert main.app.state.rate_limit_hmac_secret is None


@pytest.mark.parametrize("secret", ["", "x" * 31])
def test_hmac_secret_must_contain_at_least_32_bytes(secret):
    with pytest.raises(RuntimeError, match="at least 32 bytes"):
        rate_limiting.get_rate_limit_hmac_secret(
            {"RATE_LIMIT_HMAC_SECRET": secret}
        )


def test_hmac_secret_is_required_when_redis_is_configured():
    with pytest.raises(RuntimeError, match="at least 32 bytes"):
        rate_limiting.create_redis_client(
            "development",
            environ={
                "UPSTASH_REDIS_REST_URL": "https://example.upstash.io",
                "UPSTASH_REDIS_REST_TOKEN": "test-token",
            },
        )


def test_hmac_identifiers_are_opaque_and_domain_separated():
    secret = b"a sufficiently long test secret value"
    username_hash = rate_limiting.derive_rate_limit_identifier(
        secret,
        "username",
        "same-value",
    )
    ip_hash = rate_limiting.derive_rate_limit_identifier(
        secret,
        "ip",
        "same-value",
    )

    assert len(username_hash) == 64
    assert username_hash != ip_hash
    assert "same-value" not in username_hash
    assert "same-value" not in ip_hash


def test_atomic_reservations_and_failures_preserve_fifth_attempt_response():
    redis = AtomicFakeRedis()
    secret = b"a sufficiently long test secret value"

    async def perform_failures():
        for request_number in range(5):
            request_id = f"request-{request_number}"
            assert await rate_limiting.reserve_login_attempt(
                redis,
                secret,
                "admin",
                "192.0.2.1",
                request_id,
            ) is None
            retry_after = await rate_limiting.record_login_failure(
                redis,
                secret,
                "admin",
                "192.0.2.1",
                request_id,
            )
            if request_number < 4:
                assert retry_after is None
            else:
                assert retry_after == 900

        assert await rate_limiting.reserve_login_attempt(
            redis,
            secret,
            "admin",
            "192.0.2.1",
            "blocked-request",
        ) == 900

    asyncio.run(perform_failures())


def test_rolling_window_expiry_and_abandoned_reservations():
    redis = AtomicFakeRedis()
    secret = b"a sufficiently long test secret value"

    async def exercise_expiry():
        assert await rate_limiting.reserve_login_attempt(
            redis, secret, "admin", "192.0.2.1", "abandoned"
        ) is None
        redis.advance(rate_limiting.LOGIN_RESERVATION_TTL_SECONDS * 1000)
        assert await rate_limiting.reserve_login_attempt(
            redis, secret, "admin", "192.0.2.1", "after-abandon"
        ) is None

        await rate_limiting.record_login_failure(
            redis, secret, "admin", "192.0.2.1", "after-abandon"
        )
        for request_number in range(1, 5):
            request_id = f"failure-{request_number}"
            await rate_limiting.reserve_login_attempt(
                redis, secret, "admin", "192.0.2.1", request_id
            )
            await rate_limiting.record_login_failure(
                redis, secret, "admin", "192.0.2.1", request_id
            )

        assert await rate_limiting.reserve_login_attempt(
            redis, secret, "admin", "192.0.2.1", "before-expiry"
        ) is not None
        redis.advance(
            rate_limiting.LOGIN_ATTEMPT_WINDOW_SECONDS * 1000 + 1
        )
        assert await rate_limiting.reserve_login_attempt(
            redis, secret, "admin", "192.0.2.1", "after-expiry"
        ) is None

    asyncio.run(exercise_expiry())


def test_concurrent_reservations_never_exceed_capacity():
    redis = AtomicFakeRedis()
    secret = b"a sufficiently long test secret value"

    async def reserve_many():
        return await asyncio.gather(
            *[
                rate_limiting.reserve_login_attempt(
                    redis,
                    secret,
                    "admin",
                    "192.0.2.1",
                    f"request-{request_number}",
                )
                for request_number in range(20)
            ]
        )

    outcomes = asyncio.run(reserve_many())
    assert outcomes.count(None) == rate_limiting.LOGIN_ATTEMPT_LIMIT
    assert all(
        retry_after is not None
        for retry_after in outcomes[rate_limiting.LOGIN_ATTEMPT_LIMIT :]
    )


def test_malformed_redis_response_fails_closed():
    redis = AtomicFakeRedis()
    redis.response_overrides[rate_limiting._RESERVE_SCRIPT] = ["not", "valid"]

    with pytest.raises(rate_limiting.RedisRateLimitError):
        asyncio.run(
            rate_limiting.reserve_login_attempt(
                redis,
                b"a sufficiently long test secret value",
                "admin",
                "192.0.2.1",
                "request-1",
            )
        )


def test_redis_operation_timeout_is_bounded(monkeypatch):
    class SlowRedis:
        async def eval(self, script, keys, args):
            await asyncio.sleep(0.05)

    monkeypatch.setattr(
        rate_limiting,
        "REDIS_OPERATION_TIMEOUT_SECONDS",
        0.001,
    )
    with pytest.raises(rate_limiting.RedisRateLimitError):
        asyncio.run(
            rate_limiting.reserve_login_attempt(
                SlowRedis(),
                b"a sufficiently long test secret value",
                "admin",
                "192.0.2.1",
                "request-1",
            )
        )


def test_database_startup_failure_does_not_initialize_redis(monkeypatch):
    redis_initializations = []

    def fail_database_startup():
        raise RuntimeError("database startup failed")

    def create_redis(environment):
        redis_initializations.append(environment)

    monkeypatch.setattr(main, "initialize_security_database", fail_database_startup)
    monkeypatch.setattr(main, "get_environment", lambda: "development")
    monkeypatch.setattr(main, "create_redis_client", create_redis)

    with pytest.raises(RuntimeError, match="database startup failed"):
        with TestClient(main.app):
            pass

    assert not redis_initializations
