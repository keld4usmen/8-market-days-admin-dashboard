
import os
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import DeclarativeBase, sessionmaker

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_SQLITE_URL = f"sqlite:///{(BASE_DIR / 'admin_security.db').as_posix()}"
POSTGRESQL_DRIVER = "postgresql+psycopg"


def normalize_database_url(database_url: str) -> str:
    try:
        url = make_url(database_url)
    except ArgumentError:
        raise RuntimeError(
            "ADMIN_DATABASE_URL must be a valid database URL."
        ) from None

    if url.drivername in {
        "postgres",
        "postgresql",
        "postgres+psycopg",
        "postgres+psycopg2",
        "postgresql+psycopg",
        "postgresql+psycopg2",
    }:
        return url.set(drivername=POSTGRESQL_DRIVER).render_as_string(
            hide_password=False
        )

    if url.drivername.startswith(("postgres+", "postgresql+")):
        raise RuntimeError(
            "PostgreSQL connections must use the Psycopg 3 driver."
        )

    return database_url


def _resolve_database_url(
    environment: str,
    admin_database_url: str | None,
) -> str:
    is_production = environment.strip().lower() == "production"
    configured_url = (admin_database_url or "").strip()

    if not configured_url:
        if is_production:
            raise RuntimeError(
                "ADMIN_DATABASE_URL must be set in production."
            )
        return DEFAULT_SQLITE_URL

    normalized_url = normalize_database_url(configured_url)

    if (
        is_production
        and make_url(normalized_url).drivername != POSTGRESQL_DRIVER
    ):
        raise RuntimeError(
            "ADMIN_DATABASE_URL must use PostgreSQL with Psycopg 3 in production."
        )

    return normalized_url


DATABASE_URL = _resolve_database_url(
    os.getenv("ENVIRONMENT", ""),
    os.getenv("ADMIN_DATABASE_URL"),
)

connect_args = {}
engine_options = {
    "connect_args": connect_args,
    "pool_pre_ping": True,
}

if DATABASE_URL.startswith("sqlite"):
    connect_args["check_same_thread"] = False
elif DATABASE_URL.startswith("postgresql+psycopg://"):
    engine_options.update(
        pool_size=5,
        max_overflow=2,
        pool_timeout=30,
        pool_recycle=1800,
    )

engine = create_engine(DATABASE_URL, **engine_options)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
