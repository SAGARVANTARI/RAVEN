
from getpass import getpass

from app import app
from extensions import db
from models import User


def create_admin():

    print("RAVEN - Create Administrator Account")

    username = input("Enter admin username: ").strip()
    email = input("Enter admin email: ").strip().lower()

    password = getpass("Enter admin password: ")
    confirm_password = getpass("Confirm admin password: ")

    if not username or not email or not password:
        print("All fields are required.")
        return

    if len(password) < 12:
        print("Admin password must contain at least 12 characters.")
        return

    if password != confirm_password:
        print("Passwords do not match.")
        return

    with app.app_context():

        existing_admin = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()

        if existing_admin:
            print("Username or email already exists.")
            return

        admin = User(
            username=username,
            email=email,
            is_admin=True
        )

        admin.set_password(password)

        db.session.add(admin)
        db.session.commit()

        print("Administrator account created successfully.")


if __name__ == "__main__":
    create_admin()
