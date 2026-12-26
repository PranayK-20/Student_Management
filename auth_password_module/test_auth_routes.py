from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from auth_password_module.auth_routes import change_password
from auth_password_module.schemas import ChangePasswordRequest
from secure_app.security import hash_password, verify_password


def test_change_password_success():
    user = SimpleNamespace(
        password_hash=hash_password("OldPass@123")
    )
    db = MagicMock()

    payload = ChangePasswordRequest(
        current_password="OldPass@123",
        new_password="NewPass@123",
        confirm_password="NewPass@123"
    )

    result = change_password(payload, current_user=user, db=db)

    assert result["message"] == "Password updated successfully."
    assert verify_password("NewPass@123", user.password_hash)
    db.commit.assert_called_once()


def test_change_password_wrong_current_password():
    user = SimpleNamespace(
        password_hash=hash_password("OldPass@123")
    )
    db = MagicMock()

    payload = ChangePasswordRequest(
        current_password="WrongPass@123",
        new_password="NewPass@123",
        confirm_password="NewPass@123"
    )

    with pytest.raises(HTTPException) as exc:
        change_password(payload, current_user=user, db=db)

    assert exc.value.status_code == 400
    db.commit.assert_not_called()


def test_change_password_confirmation_mismatch():
    with pytest.raises(ValidationError):
        ChangePasswordRequest(
            current_password="OldPass@123",
            new_password="NewPass@123",
            confirm_password="DifferentPass@123"
        )
