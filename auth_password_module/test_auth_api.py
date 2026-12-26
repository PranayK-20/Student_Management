
from fastapi import FastAPI
from fastapi.testclient import TestClient
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from auth_password_module.auth_routes import router
from secure_app.database import get_db
from secure_app.security import (
    get_current_user,
    hash_password,
    verify_password
)


# Separate test application
app_for_testing = FastAPI()
app_for_testing.include_router(router)

client = TestClient(app_for_testing)


# Fresh fake data before every test
@pytest.fixture(autouse=True)
def reset_test_data():
    global fake_user, fake_db

    fake_user = SimpleNamespace(
        id=1,
        username="teststudent",
        password_hash=hash_password("OldPass@123")
    )

    fake_db = MagicMock()

    app_for_testing.dependency_overrides[get_db] = lambda: fake_db
    app_for_testing.dependency_overrides[get_current_user] = lambda: fake_user


def test_change_password_api_success():
    response = client.post(
        "/api/auth/change-password",
        json={
            "current_password": "OldPass@123",
            "new_password": "NewPass@123",
            "confirm_password": "NewPass@123"
        }
    )

    assert response.status_code == 200
    assert fake_db.commit.called


def test_change_password_api_wrong_password():
    response = client.post(
        "/api/auth/change-password",
        json={
            "current_password": "WrongPass@123",
            "new_password": "NewPass@123",
            "confirm_password": "NewPass@123"
        }
    )

    assert response.status_code == 400
    fake_db.commit.assert_not_called()


def test_password_confirmation_mismatch():
    response = client.post(
        "/api/auth/change-password",
        json={
            "current_password": "OldPass@123",
            "new_password": "NewPass@123",
            "confirm_password": "DifferentPass@123"
        }
    )

    assert response.status_code == 422


def test_new_password_same_as_current():
    response = client.post(
        "/api/auth/change-password",
        json={
            "current_password": "OldPass@123",
            "new_password": "OldPass@123",
            "confirm_password": "OldPass@123"
        }
    )

    assert response.status_code == 422


def test_old_password_rejected_after_update():
    response = client.post(
        "/api/auth/change-password",
        json={
            "current_password": "OldPass@123",
            "new_password": "NewPass@123",
            "confirm_password": "NewPass@123"
        }
    )

    assert response.status_code == 200

    assert verify_password(
        "NewPass@123",
        fake_user.password_hash
    )

    assert not verify_password(
        "OldPass@123",
        fake_user.password_hash
    )


def test_password_update_database_failure():
    fake_db.commit.side_effect = Exception("Database error")

    response = client.post(
        "/api/auth/change-password",
        json={
            "current_password": "OldPass@123",
            "new_password": "NewPass@123",
            "confirm_password": "NewPass@123"
        }
    )

    assert response.status_code == 500
    assert response.json()["detail"] == "Password update failed."
    fake_db.rollback.assert_called_once()
