
from database import Base, engine
import models


def initialize_database():
    Base.metadata.create_all(bind=engine)
    print("Admin security database initialized successfully.")
    print("Admin users, sessions, and login-attempt tables are ready.")


if __name__ == "__main__":
    initialize_database()
