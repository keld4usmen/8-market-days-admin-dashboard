import os
from collections.abc import Mapping
from urllib.parse import urlsplit

from upstash_redis.asyncio import Redis


UPSTASH_REDIS_REST_URL = "UPSTASH_REDIS_REST_URL"
UPSTASH_REDIS_REST_TOKEN = "UPSTASH_REDIS_REST_TOKEN"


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

    return Redis(
        url=redis_url,
        token=redis_token,
        allow_telemetry=False,
    )
