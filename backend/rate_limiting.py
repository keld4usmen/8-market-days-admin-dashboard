import asyncio
import hashlib
import hmac
import logging
import os
from collections.abc import Mapping
from urllib.parse import urlsplit

from upstash_redis.asyncio import Redis


UPSTASH_REDIS_REST_URL = "UPSTASH_REDIS_REST_URL"
UPSTASH_REDIS_REST_TOKEN = "UPSTASH_REDIS_REST_TOKEN"
RATE_LIMIT_HMAC_SECRET = "RATE_LIMIT_HMAC_SECRET"
LOGIN_ATTEMPT_LIMIT = 5
LOGIN_ATTEMPT_WINDOW_SECONDS = 15 * 60
LOGIN_RESERVATION_TTL_SECONDS = LOGIN_ATTEMPT_WINDOW_SECONDS
REDIS_OPERATION_TIMEOUT_SECONDS = 5

logger = logging.getLogger(__name__)

_COMMON_SCRIPT = """
local function now_ms()
    local time = redis.call("TIME")
    return tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
end

local function prune(fail_key, reservation_key, now, window_ms)
    redis.call("ZREMRANGEBYSCORE", fail_key, "-inf", "(" .. tostring(now - window_ms))
    redis.call("ZREMRANGEBYSCORE", reservation_key, "-inf", tostring(now))
end

local function count_entries(fail_key, reservation_key)
    return redis.call("ZCARD", fail_key) + redis.call("ZCARD", reservation_key)
end

local function earliest_expiry(fail_key, reservation_key, window_ms)
    local earliest = nil
    local failed = redis.call("ZRANGE", fail_key, 0, 0, "WITHSCORES")
    if #failed > 0 then
        earliest = tonumber(failed[2]) + window_ms
    end

    local reservations = redis.call("ZRANGE", reservation_key, 0, 0, "WITHSCORES")
    if #reservations > 0 then
        local reservation_expiry = tonumber(reservations[2])
        if earliest == nil or reservation_expiry < earliest then
            earliest = reservation_expiry
        end
    end
    return earliest
end

local function retry_after(fail_key, reservation_key, now, window_ms)
    local expiry = earliest_expiry(fail_key, reservation_key, window_ms)
    if expiry == nil then
        return 1
    end
    return math.max(1, math.ceil((expiry - now) / 1000))
end
"""

_RESERVE_SCRIPT = _COMMON_SCRIPT + """
local now = now_ms()
local limit = tonumber(ARGV[2])
local window_ms = tonumber(ARGV[3])
local reservation_ms = tonumber(ARGV[4])

prune(KEYS[1], KEYS[3], now, window_ms)
prune(KEYS[2], KEYS[4], now, window_ms)

if count_entries(KEYS[1], KEYS[3]) >= limit then
    return {0, retry_after(KEYS[1], KEYS[3], now, window_ms)}
end
if count_entries(KEYS[2], KEYS[4]) >= limit then
    return {0, retry_after(KEYS[2], KEYS[4], now, window_ms)}
end

local expires_at = now + reservation_ms
redis.call("ZADD", KEYS[3], expires_at, ARGV[1])
redis.call("ZADD", KEYS[4], expires_at, ARGV[1])
redis.call("PEXPIRE", KEYS[3], reservation_ms + 1000)
redis.call("PEXPIRE", KEYS[4], reservation_ms + 1000)
return {1, 0}
"""

_RECORD_FAILURE_SCRIPT = _COMMON_SCRIPT + """
local now = now_ms()
local limit = tonumber(ARGV[2])
local window_ms = tonumber(ARGV[3])

prune(KEYS[1], KEYS[3], now, window_ms)
prune(KEYS[2], KEYS[4], now, window_ms)
redis.call("ZREM", KEYS[3], ARGV[1])
redis.call("ZREM", KEYS[4], ARGV[1])
if redis.call("ZCARD", KEYS[3]) == 0 then
    redis.call("DEL", KEYS[3])
end
if redis.call("ZCARD", KEYS[4]) == 0 then
    redis.call("DEL", KEYS[4])
end

if count_entries(KEYS[1], KEYS[3]) >= limit then
    return {0, retry_after(KEYS[1], KEYS[3], now, window_ms)}
end
if count_entries(KEYS[2], KEYS[4]) >= limit then
    return {0, retry_after(KEYS[2], KEYS[4], now, window_ms)}
end

redis.call("ZADD", KEYS[1], now, ARGV[1])
redis.call("ZADD", KEYS[2], now, ARGV[1])
redis.call("PEXPIRE", KEYS[1], window_ms + 1000)
redis.call("PEXPIRE", KEYS[2], window_ms + 1000)

if redis.call("ZCARD", KEYS[1]) >= limit then
    return {0, retry_after(KEYS[1], KEYS[3], now, window_ms)}
end
if redis.call("ZCARD", KEYS[2]) >= limit then
    return {0, retry_after(KEYS[2], KEYS[4], now, window_ms)}
end
return {1, 0}
"""

_FINALIZE_SUCCESS_SCRIPT = _COMMON_SCRIPT + """
local now = now_ms()
local window_ms = tonumber(ARGV[2])
prune(KEYS[1], KEYS[3], now, window_ms)
prune(KEYS[2], KEYS[4], now, window_ms)
redis.call("ZREM", KEYS[3], ARGV[1])
redis.call("ZREM", KEYS[4], ARGV[1])
if redis.call("ZCARD", KEYS[3]) == 0 then
    redis.call("DEL", KEYS[3])
end
if redis.call("ZCARD", KEYS[4]) == 0 then
    redis.call("DEL", KEYS[4])
end
redis.call("DEL", KEYS[1])
return 1
"""

_RELEASE_SCRIPT = _COMMON_SCRIPT + """
local now = now_ms()
local window_ms = tonumber(ARGV[2])
prune(KEYS[1], KEYS[3], now, window_ms)
prune(KEYS[2], KEYS[4], now, window_ms)
redis.call("ZREM", KEYS[3], ARGV[1])
redis.call("ZREM", KEYS[4], ARGV[1])
if redis.call("ZCARD", KEYS[3]) == 0 then
    redis.call("DEL", KEYS[3])
end
if redis.call("ZCARD", KEYS[4]) == 0 then
    redis.call("DEL", KEYS[4])
end
return 1
"""


class RedisRateLimitError(Exception):
    """Safe-to-handle failure of a Redis login rate-limit operation."""


def get_rate_limit_hmac_secret(
    environ: Mapping[str, str] | None = None,
) -> bytes:
    settings = os.environ if environ is None else environ
    secret = settings.get(RATE_LIMIT_HMAC_SECRET, "").strip()
    secret_bytes = secret.encode("utf-8")
    if len(secret_bytes) < 32:
        raise RuntimeError(
            "RATE_LIMIT_HMAC_SECRET must contain at least 32 bytes."
        )
    return secret_bytes


def derive_rate_limit_identifier(
    secret: bytes,
    domain: str,
    identifier: str,
) -> str:
    if domain not in {"username", "ip"}:
        raise ValueError("Unsupported rate-limit identifier domain.")
    message = domain.encode("ascii") + b"\0" + identifier.encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _login_keys(secret: bytes, username: str, ip_address: str) -> list[str]:
    username_hash = derive_rate_limit_identifier(
        secret,
        "username",
        username,
    )
    ip_hash = derive_rate_limit_identifier(secret, "ip", ip_address)
    return [
        f"8md:login:v1:user-fail:{username_hash}",
        f"8md:login:v1:ip-fail:{ip_hash}",
        f"8md:login:v1:user-reservation:{username_hash}",
        f"8md:login:v1:ip-reservation:{ip_hash}",
    ]


def _safe_log_failure(category: str, exception: Exception) -> None:
    logger.warning(
        "Redis login rate limiting operation failed",
        extra={
            "error_category": category,
            "exception_class": type(exception).__name__,
        },
    )


async def _evaluate(
    redis_client: Redis,
    script: str,
    keys: list[str],
    args: list[str],
):
    try:
        return await asyncio.wait_for(
            redis_client.eval(script, keys=keys, args=args),
            timeout=REDIS_OPERATION_TIMEOUT_SECONDS,
        )
    except Exception as exception:
        _safe_log_failure("redis_request", exception)
        raise RedisRateLimitError from None


def _parse_decision(result) -> tuple[bool, int]:
    if (
        not isinstance(result, (list, tuple))
        or len(result) != 2
        or type(result[0]) is not int
        or result[0] not in (0, 1)
        or type(result[1]) is not int
        or result[1] < 0
        or (result[0] == 1 and result[1] != 0)
        or (result[0] == 0 and result[1] < 1)
    ):
        exception = ValueError("Malformed Redis rate-limit response.")
        _safe_log_failure("malformed_response", exception)
        raise RedisRateLimitError from None
    return result[0] == 1, result[1]


def _parse_success(result) -> None:
    if type(result) is not int or result != 1:
        exception = ValueError("Malformed Redis rate-limit response.")
        _safe_log_failure("malformed_response", exception)
        raise RedisRateLimitError from None


def _script_arguments(request_id: str) -> list[str]:
    return [
        request_id,
        str(LOGIN_ATTEMPT_LIMIT),
        str(LOGIN_ATTEMPT_WINDOW_SECONDS * 1000),
        str(LOGIN_RESERVATION_TTL_SECONDS * 1000),
    ]


async def reserve_login_attempt(
    redis_client: Redis,
    secret: bytes,
    username: str,
    ip_address: str,
    request_id: str,
) -> int | None:
    """Atomically reserve capacity in both rolling-window dimensions.

    Reservations consume one of the same five slots before credential work.
    Failure finalization swaps a reservation for a failure only if capacity
    remains, even if its lease expired; success releases its own reservation
    and clears username failures, never IP failures. The rolling-window lease
    bounds abandoned reservations to the same period as failed attempts.
    """
    result = await _evaluate(
        redis_client,
        _RESERVE_SCRIPT,
        _login_keys(secret, username, ip_address),
        _script_arguments(request_id),
    )
    admitted, retry_after = _parse_decision(result)
    return None if admitted else retry_after


async def record_login_failure(
    redis_client: Redis,
    secret: bytes,
    username: str,
    ip_address: str,
    request_id: str,
) -> int | None:
    result = await _evaluate(
        redis_client,
        _RECORD_FAILURE_SCRIPT,
        _login_keys(secret, username, ip_address),
        _script_arguments(request_id),
    )
    not_limited, retry_after = _parse_decision(result)
    return None if not_limited else retry_after


async def finalize_login_success(
    redis_client: Redis,
    secret: bytes,
    username: str,
    ip_address: str,
    request_id: str,
) -> None:
    result = await _evaluate(
        redis_client,
        _FINALIZE_SUCCESS_SCRIPT,
        _login_keys(secret, username, ip_address),
        [request_id, str(LOGIN_ATTEMPT_WINDOW_SECONDS * 1000)],
    )
    _parse_success(result)


async def release_login_reservation(
    redis_client: Redis,
    secret: bytes,
    username: str,
    ip_address: str,
    request_id: str,
) -> None:
    result = await _evaluate(
        redis_client,
        _RELEASE_SCRIPT,
        _login_keys(secret, username, ip_address),
        [request_id, str(LOGIN_ATTEMPT_WINDOW_SECONDS * 1000)],
    )
    _parse_success(result)


def create_redis_client(
    environment: str,
    environ: Mapping[str, str] | None = None,
) -> Redis | None:
    settings = os.environ if environ is None else environ
    redis_url = settings.get(UPSTASH_REDIS_REST_URL, "").strip()
    redis_token = settings.get(UPSTASH_REDIS_REST_TOKEN, "")

    if environment not in {"development", "production"}:
        raise RuntimeError("ENVIRONMENT must be development or production.")

    if not redis_url and not redis_token:
        if environment == "development":
            return None
        raise RuntimeError(
            "Upstash Redis is required in production. Configure "
            "UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN."
        )

    if not redis_url or not redis_token.strip():
        raise RuntimeError(
            "Configure both UPSTASH_REDIS_REST_URL and "
            "UPSTASH_REDIS_REST_TOKEN."
        )

    try:
        parsed_url = urlsplit(redis_url)
    except ValueError:
        raise RuntimeError(
            "UPSTASH_REDIS_REST_URL must be a valid HTTPS endpoint."
        ) from None

    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username
        or parsed_url.password
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise RuntimeError(
            "UPSTASH_REDIS_REST_URL must be a valid HTTPS endpoint."
        )

    get_rate_limit_hmac_secret(settings)
    return Redis(
        url=redis_url,
        token=redis_token,
        allow_telemetry=False,
    )
