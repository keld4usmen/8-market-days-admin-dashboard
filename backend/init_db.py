
from database import Base, engine
import models
from security import get_environment


def initialize_database():
    if get_environment() == "production":
        raise RuntimeError(
            "init_db.py is disabled in production; use Alembic migrations."
        )

    Base.metadata.create_all(bind=engine)
    print("Admin security database initialized successfully.")
    print("Admin users, sessions, and login-attempt tables are ready.")


if __name__ == "__main__":
    initialize_database()
