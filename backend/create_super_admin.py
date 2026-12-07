
import getpass

from sqlalchemy import select

from database import SessionLocal
from models import AdminUser
from rbac import SUPER_ADMIN
from security import hash_password


def create_super_admin():
    db = SessionLocal()

    try:
        existing_admin = db.scalar(
            select(AdminUser).where(
                AdminUser.role == SUPER_ADMIN
            )
        )

        if existing_admin:
            print("A Super Admin account already exists.")
            return

        username = input("Choose Super Admin username: ").strip().lower()
        full_name = input("Enter your full name: ").strip()

        if not username or not full_name:
            print("Username and full name are required.")
            return

        if db.scalar(
            select(AdminUser).where(
                AdminUser.username == username
            )
        ):
            print("This username is already registered.")
            return

        password = getpass.getpass("Create a strong password: ")
        confirm_password = getpass.getpass("Confirm password: ")

        if password != confirm_password:
            print("Passwords do not match.")
            return

        if len(password) < 12:
            print("Password must contain at least 12 characters.")
            return

        admin = AdminUser(
            username=username,
            full_name=full_name,
            password_hash=hash_password(password),
            role=SUPER_ADMIN,
            is_active=True,
            must_change_password=True,
        )

        db.add(admin)
        db.commit()

        print("\nSuper Admin account created successfully.")
        print("You must change your password at first login.")

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    create_super_admin()
