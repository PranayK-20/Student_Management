from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    "overrides",
    [
        {"username": "ab"},
        {"email": "not-an-email"},
        {"full_name": "  "},
        {"password": "short"},
        {"tenant_id": 0},
        {"unexpected": "field"},
    ],
)
def test_registration_rejects_invalid_fields(
    secure_client: TestClient,
    overrides: dict[str, Any],
) -> None:
    payload: dict[str, Any] = {
        "username": "new-student",
        "email": "new.student@example.test",
        "full_name": "New Student",
        "password": "SecurePass123",
        "tenant_id": 1,
        "role": "Student",
    }
    payload.update(overrides)

    response = secure_client.post("/api/auth/register", json=payload)

    assert response.status_code == 422


@pytest.mark.parametrize("role", ["Admin", "Teacher"])
def test_self_registration_cannot_grant_privileged_roles(
    secure_client: TestClient,
    role: str,
) -> None:
    response = secure_client.post(
        "/api/auth/register",
        json={
            "username": f"new-{role.lower()}",
            "email": f"new-{role.lower()}@example.test",
            "full_name": "New Account",
            "password": "SecurePass123",
            "tenant_id": 1,
            "role": role,
        },
    )

    assert response.status_code == 403


@pytest.mark.parametrize(
    "overrides",
    [
        {"year": 0},
        {"year": 7},
        {"gpa": -0.01},
        {"gpa": 10.01},
        {"email": "invalid-email"},
        {"roll_number": "BAD!"},
        {"full_name": ""},
        {"unexpected": "field"},
    ],
)
def test_student_creation_rejects_invalid_or_out_of_range_fields(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    student_payload: dict[str, Any],
    overrides: dict[str, Any],
) -> None:
    payload = {**student_payload, **overrides}

    response = secure_client.post(
        "/api/students",
        headers=auth_headers("admin-a"),
        json=payload,
    )

    assert response.status_code == 422
