from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from secure_app import models, security


@pytest.mark.parametrize(
    ("username", "password", "active", "expected_status"),
    [
        ("student-a", "Password@123", True, 200),
        ("student-a@example.test", "Password@123", True, 200),
        ("student-a", "incorrect-password", True, 401),
        ("missing-user", "Password@123", True, 401),
        ("student-a", "Password@123", False, 403),
    ],
)
def test_login_accepts_valid_credentials_and_rejects_invalid_accounts(
    secure_client: TestClient,
    secure_database_bundle: dict[str, Any],
    seeded: dict[str, Any],
    username: str,
    password: str,
    active: bool,
    expected_status: int,
) -> None:
    if not active:
        with secure_database_bundle["factory"]() as db:
            user = db.get(models.User, seeded["users"]["student_a"])
            assert user is not None
            user.is_active = False
            db.commit()

    response = secure_client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )

    assert response.status_code == expected_status
    if expected_status == 200:
        assert response.json()["token_type"] == "bearer"
        assert response.json()["access_token"]


def _signed_token(
    *,
    user_id: int,
    tenant_id: int,
    jti: str | None = None,
    expires_at: datetime | None = None,
    secret: str | None = None,
    include_jti: bool = True,
) -> str:
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "tenant_id": tenant_id,
        "role": "Student",
        "exp": expires_at or (datetime.now(timezone.utc) + timedelta(minutes=5)),
    }
    if include_jti:
        payload["jti"] = jti or uuid4().hex
    return jwt.encode(
        payload,
        secret or security.JWT_SECRET_KEY,
        algorithm=security.JWT_ALGORITHM,
    )


@pytest.mark.parametrize(
    ("token_kind", "expected_status"),
    [
        ("missing", 401),
        ("malformed", 401),
        ("invalid_signature", 401),
        ("expired", 401),
        ("missing_claim", 401),
        ("unknown_session", 401),
    ],
)
def test_authentication_rejects_invalid_or_untracked_tokens(
    secure_client: TestClient,
    seeded: dict[str, Any],
    token_kind: str,
    expected_status: int,
) -> None:
    if token_kind == "missing":
        headers = {}
    else:
        common = {
            "user_id": seeded["users"]["student_a"],
            "tenant_id": seeded["tenants"]["a"],
        }
        if token_kind == "malformed":
            token = "not-a-jwt"
        elif token_kind == "invalid_signature":
            token = _signed_token(**common, secret="not-the-application-secret")
        elif token_kind == "expired":
            token = _signed_token(
                **common,
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
            )
        elif token_kind == "missing_claim":
            token = _signed_token(**common, include_jti=False)
        else:
            token = _signed_token(**common, jti="untracked-session")
        headers = {"Authorization": f"Bearer {token}"}

    response = secure_client.get("/api/auth/me", headers=headers)

    assert response.status_code == expected_status


def test_logout_revokes_the_current_token(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    headers = auth_headers("student-a")
    logout_response = secure_client.post("/api/auth/logout", headers=headers)

    assert logout_response.status_code == 200
    assert secure_client.get("/api/auth/me", headers=headers).status_code == 401


def test_persisted_revocation_is_checked_on_each_request(
    secure_client: TestClient,
    secure_database_bundle: dict[str, Any],
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    headers = auth_headers("student-a")
    with secure_database_bundle["factory"]() as db:
        token_row = db.scalar(
            select(models.SessionToken).where(
                models.SessionToken.user_id == seeded["users"]["student_a"]
            )
        )
        assert token_row is not None
        token_row.revoked = True
        db.commit()

    response = secure_client.get("/api/auth/me", headers=headers)

    assert response.status_code == 401


def test_existing_token_is_rejected_after_account_deactivation(
    secure_client: TestClient,
    secure_database_bundle: dict[str, Any],
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    headers = auth_headers("student-a")
    with secure_database_bundle["factory"]() as db:
        user = db.get(models.User, seeded["users"]["student_a"])
        assert user is not None
        user.is_active = False
        db.commit()

    response = secure_client.get("/api/auth/me", headers=headers)

    assert response.status_code == 401
