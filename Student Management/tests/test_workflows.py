from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from secure_app import models


def test_metadata_identifies_secure_edition(secure_client: TestClient) -> None:
    response = secure_client.get("/api/meta")

    assert response.status_code == 200
    assert response.json()["mode"] == "secure"


def test_health_endpoint_checks_the_test_database(
    secure_client: TestClient,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "connected", "mode": "secure"}


def test_public_tenant_list_returns_only_seeded_colleges(
    secure_client: TestClient,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.get("/api/tenants/public")

    assert response.status_code == 200
    assert {tenant["id"] for tenant in response.json()} == set(seeded["tenants"].values())


def test_student_self_registration_creates_linked_student_record(
    secure_client: TestClient,
    secure_database_bundle: dict[str, Any],
    seeded: dict[str, Any],
) -> None:
    response = secure_client.post(
        "/api/auth/register",
        json={
            "username": "registered-student",
            "email": "registered-student@example.test",
            "full_name": "Registered Student",
            "password": "SecurePass123",
            "tenant_id": seeded["tenants"]["a"],
            "role": "Student",
        },
    )

    assert response.status_code == 201
    registered_user = response.json()["user"]
    assert registered_user["role"] == "Student"
    assert registered_user["tenant_id"] == seeded["tenants"]["a"]
    with secure_database_bundle["factory"]() as db:
        record = db.scalar(
            select(models.Student).where(models.Student.user_id == registered_user["id"])
        )
        assert record is not None
        assert record.tenant_id == seeded["tenants"]["a"]


@pytest.mark.parametrize(
    ("field", "conflicting_value"),
    [
        ("username", "admin-a"),
        ("email", "admin-a@example.test"),
    ],
)
def test_registration_rejects_duplicate_username_or_email(
    secure_client: TestClient,
    seeded: dict[str, Any],
    field: str,
    conflicting_value: str,
) -> None:
    payload = {
        "username": "new-unique-user",
        "email": "new.unique.user@example.test",
        "full_name": "New Unique User",
        "password": "SecurePass123",
        "tenant_id": seeded["tenants"]["a"],
        "role": "Student",
    }
    payload[field] = conflicting_value

    response = secure_client.post("/api/auth/register", json=payload)

    assert response.status_code == 409


def test_admin_can_create_student_in_their_own_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    student_payload: dict[str, Any],
) -> None:
    payload = {**student_payload, "roll_number": "new-101"}
    response = secure_client.post(
        "/api/students",
        headers=auth_headers("admin-a"),
        json=payload,
    )

    assert response.status_code == 201
    assert response.json()["tenant_id"] == seeded["tenants"]["a"]
    assert response.json()["roll_number"] == "NEW-101"
    assert response.json()["version"] == 1


def test_student_creation_rejects_duplicate_tenant_roll_number(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    student_payload: dict[str, Any],
) -> None:
    payload = {**student_payload, "roll_number": "ALPHA-001"}
    response = secure_client.post(
        "/api/students",
        headers=auth_headers("admin-a"),
        json=payload,
    )

    assert response.status_code == 409


def test_admin_can_delete_student_in_their_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    student_id = seeded["students"]["peer_a"]
    delete_response = secure_client.delete(
        f"/api/students/{student_id}",
        headers=auth_headers("admin-a"),
    )

    assert delete_response.status_code == 200
    assert secure_client.get(
        f"/api/students/{student_id}",
        headers=auth_headers("admin-a"),
    ).status_code == 404


def test_admin_can_create_a_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.post(
        "/api/tenants",
        headers=auth_headers("admin-a"),
        json={"college_name": "Gamma College", "code": "GAMMA"},
    )

    assert response.status_code == 201
    assert response.json()["college_name"] == "Gamma College"
    assert response.json()["code"] == "GAMMA"


@pytest.mark.parametrize(
    "payload",
    [
        {"college_name": "Alpha College", "code": "NEWCODE"},
        {"college_name": "New College", "code": "ALPHA"},
    ],
)
def test_tenant_creation_rejects_duplicate_name_or_code(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    payload: dict[str, str],
) -> None:
    response = secure_client.post(
        "/api/tenants",
        headers=auth_headers("admin-a"),
        json=payload,
    )

    assert response.status_code == 409


def test_teacher_cannot_create_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.post(
        "/api/tenants",
        headers=auth_headers("teacher-a"),
        json={"college_name": "Gamma College", "code": "GAMMA"},
    )

    assert response.status_code == 403


@pytest.mark.parametrize("username", ["admin-a", "teacher-a"])
def test_teacher_directory_is_scoped_to_the_current_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    username: str,
) -> None:
    response = secure_client.get("/api/teachers", headers=auth_headers(username))

    assert response.status_code == 200
    assert {teacher["username"] for teacher in response.json()} == {
        "teacher-a",
        "teacher-a-other",
    }


def test_admin_user_directory_is_tenant_scoped(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.get("/api/users", headers=auth_headers("admin-a"))

    assert response.status_code == 200
    users = response.json()
    assert users
    assert all(user["tenant_id"] == seeded["tenants"]["a"] for user in users)
    assert all(user["username"] != "admin-b" for user in users)


def test_admin_can_assign_role_to_user_in_their_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.put(
        f"/api/users/{seeded['users']['peer_a']}/assign",
        headers=auth_headers("admin-a"),
        json={"tenant_id": seeded["tenants"]["a"], "role": "Teacher"},
    )

    assert response.status_code == 200
    assert response.json()["role"] == "Teacher"
    assert response.json()["tenant_id"] == seeded["tenants"]["a"]


def test_admin_cannot_assign_user_from_another_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.put(
        f"/api/users/{seeded['users']['student_b']}/assign",
        headers=auth_headers("admin-a"),
        json={"tenant_id": seeded["tenants"]["a"], "role": "Student"},
    )

    assert response.status_code == 403


@pytest.mark.parametrize(
    ("user_id", "tenant_id", "expected_status"),
    [
        (9999, 1, 404),
        (None, 9999, 404),
    ],
)
def test_user_assignment_rejects_unknown_user_or_tenant(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    user_id: int | None,
    tenant_id: int,
    expected_status: int,
) -> None:
    target_user_id = user_id or seeded["users"]["peer_a"]
    response = secure_client.put(
        f"/api/users/{target_user_id}/assign",
        headers=auth_headers("admin-a"),
        json={"tenant_id": tenant_id, "role": "Teacher"},
    )

    assert response.status_code == expected_status


def test_student_cannot_reassign_user_roles(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
) -> None:
    response = secure_client.put(
        f"/api/users/{seeded['users']['peer_a']}/assign",
        headers=auth_headers("student-a"),
        json={"tenant_id": seeded["tenants"]["a"], "role": "Teacher"},
    )

    assert response.status_code == 403
