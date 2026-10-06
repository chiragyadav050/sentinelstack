import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app  # noqa: E402
from app.config import TestConfig  # noqa: E402
from app.extensions import db  # noqa: E402
from app.models import Employee, User  # noqa: E402

TEST_PASSWORD = "Str0ng!Passw0rd"


@pytest.fixture()
def app():
    app = create_app(TestConfig)
    with app.app_context():
        admin = User(username="admin", email="admin@test.example.com", role="admin")
        admin.set_password(TEST_PASSWORD)
        user = User(username="alice", email="alice@test.example.com", role="user")
        user.set_password(TEST_PASSWORD)
        db.session.add_all([admin, user, Employee(name="Test Person", email="t@test.example.com", department="HR", role="Clerk")])
        db.session.commit()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def login(client, username="admin", password=TEST_PASSWORD):
    return client.post("/login", data={"username": username, "password": password})
