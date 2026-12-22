from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient


@pytest.mark.vulnerable
def test_vulnerable_app_allows_student_to_open_admin_dashboard(
    vulnerable_client: TestClient,
    vulnerable_auth_headers: Any,
    vulnerable_seeded: dict[str, Any],
) -> None:
    response = vulnerable_client.get(
        "/api/dashboard/admin",
        headers=vulnerable_auth_headers("student-a"),
    )

    assert response.status_code == 200


@pytest.mark.vulnerable
def test_vulnerable_app_exposes_foreign_tenant_student_list(
    vulnerable_client: TestClient,
    vulnerable_auth_headers: Any,
    vulnerable_seeded: dict[str, Any],
) -> None:
    response = vulnerable_client.get(
        f"/api/students?tenant_id={vulnerable_seeded['tenants']['b']}",
        headers=vulnerable_auth_headers("student-a"),
    )

    assert response.status_code == 200
    assert [row["id"] for row in response.json()] == [
        vulnerable_seeded["students"]["self_b"]
    ]


@pytest.mark.vulnerable
def test_vulnerable_app_allows_self_registration_as_admin(
    vulnerable_client: TestClient,
    vulnerable_seeded: dict[str, Any],
) -> None:
    response = vulnerable_client.post(
        "/api/auth/register",
        json={
            "username": "self-made-admin",
            "email": "self-made-admin@example.test",
            "full_name": "Self Made Admin",
            "password": "Password@123",
            "tenant_id": 1,
            "role": "Admin",
        },
    )

    assert response.status_code == 201
    assert response.json()["user"]["role"] == "Admin"


@pytest.mark.vulnerable
def test_vulnerable_app_keeps_token_valid_after_logout(
    vulnerable_client: TestClient,
    vulnerable_auth_headers: Any,
    vulnerable_seeded: dict[str, Any],
) -> None:
    headers = vulnerable_auth_headers("student-a")
    assert vulnerable_client.post("/api/auth/logout", headers=headers).status_code == 200

    assert vulnerable_client.get("/api/auth/me", headers=headers).status_code == 200


@pytest.mark.vulnerable
def test_vulnerable_app_accepts_student_creation_in_another_tenant(
    vulnerable_client: TestClient,
    vulnerable_auth_headers: Any,
    vulnerable_seeded: dict[str, Any],
) -> None:
    response = vulnerable_client.post(
        "/api/students",
        headers=vulnerable_auth_headers("student-a"),
        json={
            "roll_number": "BETA-999",
            "full_name": "Foreign Tenant Student",
            "email": "foreign.student@example.test",
            "department": "Computing",
            "year": 2,
            "gpa": 8.0,
            "tenant_id": vulnerable_seeded["tenants"]["b"],
        },
    )

    assert response.status_code == 201
    assert response.json()["tenant_id"] == vulnerable_seeded["tenants"]["b"]


@pytest.mark.vulnerable
def test_vulnerable_app_overwrites_a_newer_record_with_a_stale_version(
    vulnerable_client: TestClient,
    vulnerable_auth_headers: Any,
    vulnerable_seeded: dict[str, Any],
) -> None:
    headers = vulnerable_auth_headers("admin-a")
    student_id = vulnerable_seeded["students"]["self_a"]
    payload = {
        "full_name": "First Update",
        "email": "first.update@example.test",
        "department": "Computing",
        "year": 2,
        "gpa": 8.0,
        "version": 1,
    }
    assert vulnerable_client.put(
        f"/api/students/{student_id}",
        headers=headers,
        json=payload,
    ).status_code == 200

    stale_payload = {**payload, "full_name": "Stale Update"}
    response = vulnerable_client.put(
        f"/api/students/{student_id}",
        headers=headers,
        json=stale_payload,
    )

    assert response.status_code == 200
    assert response.json()["full_name"] == "Stale Update"
