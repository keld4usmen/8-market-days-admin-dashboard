
import hashlib
import ipaddress
import os
import secrets
from urllib.parse import urlsplit

from pwdlib import PasswordHash
from fastapi import HTTPException, Request


password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, stored_hash: str) -> bool:
    return password_hash.verify(password, stored_hash)


def generate_secure_token() -> str:
    return secrets.token_urlsafe(48)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def normalize_origin(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("Frontend origin cannot be empty.")
    if value != value.strip():
        raise ValueError("Frontend origin cannot contain surrounding whitespace.")
    if any(character.isspace() for character in value):
        raise ValueError("Frontend origin cannot contain whitespace.")
    if "\\" in value:
        raise ValueError("Frontend origin cannot contain backslashes.")
    if "#" in value:
        raise ValueError("Frontend origin cannot contain fragments.")
    if "?" in value:
        raise ValueError("Frontend origin cannot contain query strings.")

    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Frontend origins must use HTTP or HTTPS.")
    if not parsed.hostname:
        raise ValueError("Frontend origin must include a hostname.")
    if parsed.username or parsed.password:
        raise ValueError("Frontend origins cannot include credentials.")
    if parsed.path:
        raise ValueError("Frontend origins cannot include a path.")
    if parsed.query:
        raise ValueError("Frontend origin cannot include a query string.")
    if parsed.fragment:
        raise ValueError("Frontend origins cannot include a query or fragment.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Frontend origin contains an invalid port.") from exc

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname.lower()

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("Frontend origin contains an invalid hostname.") from exc

    try:
        ipaddress.ip_address(ascii_hostname)
    except ValueError:
        if all(
            character.isdigit() or character == "."
            for character in ascii_hostname
        ):
            raise ValueError("Frontend origin contains an invalid IP address.")
        if len(ascii_hostname) > 253:
            raise ValueError("Frontend origin contains an invalid hostname.")
        labels = ascii_hostname.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(character.isalnum() or character == "-" for character in label)
            for label in labels
        ):
            raise ValueError("Frontend origin contains an invalid hostname.")

    if ":" in hostname:
        hostname = f"[{hostname}]"

    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{scheme}://{hostname}:{port}"
    return f"{scheme}://{hostname}"


def get_environment() -> str:
    environment = os.getenv("ENVIRONMENT", "development").strip().lower()
    if environment not in ("development", "production"):
        raise ValueError(
            "ENVIRONMENT must be exactly 'development' or 'production'."
        )
    return environment


def get_trusted_frontend_origins() -> list[str]:
    environment = get_environment()
    configured = os.getenv("FRONTEND_ORIGINS")

    if configured:
        raw_origins = [origin.strip() for origin in configured.split(",") if origin.strip()]
    elif environment == "production":
        raise ValueError(
            "FRONTEND_ORIGINS must contain at least one HTTPS origin in production."
        )
    else:
        raw_origins = ["http://localhost:5173"]

    normalized = []
    for raw_origin in raw_origins:
        try:
            origin = normalize_origin(raw_origin)
        except ValueError as exc:
            raise ValueError(
                f"Malformed FRONTEND_ORIGINS entry: {exc}"
            ) from exc

        if environment == "production" and not origin.startswith("https://"):
            raise ValueError(
                "FRONTEND_ORIGINS must contain only HTTPS origins in production."
            )
        if origin not in normalized:
            normalized.append(origin)

    if not normalized:
        raise ValueError("FRONTEND_ORIGINS must contain at least one origin.")

    return normalized


def origin_matches(origin: str, trusted_origins: list[str]) -> bool:
    try:
        normalized = normalize_origin(origin)
    except ValueError:
        return False
    return normalized in trusted_origins


def referer_matches(referer: str, trusted_origins: list[str]) -> bool:
    if not referer or referer.strip().lower() == "null":
        return False

    try:
        parsed = urlsplit(referer.strip())
        if parsed.scheme not in ("http", "https"):
            return False
        if not parsed.hostname:
            return False
        if parsed.username or parsed.password:
            return False

        scheme = parsed.scheme.lower()
        hostname = parsed.hostname.lower()
        if ":" in hostname:
            hostname = f"[{hostname}]"

        port = parsed.port
        default_port = 443 if scheme == "https" else 80
        effective_origin = f"{scheme}://{hostname}"
        if port is not None and port != default_port:
            effective_origin = f"{scheme}://{hostname}:{port}"
    except (ValueError, UnicodeError):
        return False

    return effective_origin in trusted_origins


def require_trusted_origin(request: Request) -> None:
    try:
        environment = get_environment()
    except ValueError as exc:
        raise HTTPException(
            status_code=500,
            detail="Server environment configuration is invalid.",
        ) from exc

    try:
        trusted_origins = get_trusted_frontend_origins()
    except ValueError as exc:
        raise HTTPException(
            status_code=500,
            detail="Frontend origin configuration is invalid.",
        ) from exc

    origin = request.headers.get("origin")
    if origin is not None:
        if origin.strip().lower() == "null":
            raise HTTPException(
                status_code=403,
                detail="Untrusted request origin.",
            )
        if not origin_matches(origin, trusted_origins):
            raise HTTPException(
                status_code=403,
                detail="Untrusted request origin.",
            )
        return

    referer = request.headers.get("referer")
    if referer is not None:
        if not referer_matches(referer, trusted_origins):
            raise HTTPException(
                status_code=403,
                detail="Untrusted request origin.",
            )
        return

    allow_missing = (
        environment != "production"
        and os.getenv("ALLOW_MISSING_ORIGIN_HEADERS", "false").strip().lower() == "true"
    )
    if not allow_missing:
        raise HTTPException(
            status_code=403,
            detail="Request origin is required.",
        )
