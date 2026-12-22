from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    ("username", "expected_records"),
    [
        ("admin-a", {"self_a", "peer_a"}),
        ("teacher-a", {"self_a", "peer_a"}),
        ("student-a", {"self_a"}),
    ],
)
def test_student_collection_is_tenant_scoped_and_student_owned(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    username: str,
    expected_records: set[str],
) -> None:
    response = secure_client.get("/api/students", headers=auth_headers(username))

    assert response.status_code == 200
    records = response.json()
    expected_ids = {seeded["students"][key] for key in expected_records}
    assert {record["id"] for record in records} == expected_ids
    assert all(record["tenant_id"] == seeded["tenants"]["a"] for record in records)


@pytest.mark.parametrize(
    ("username", "record_key", "expected_status"),
    [
        ("student-a", "self_a", 200),
        ("student-a", "peer_a", 403),
        ("student-a", "self_b", 403),
        ("admin-a", "peer_a", 200),
        ("admin-a", "self_b", 403),
        ("teacher-a", "self_b", 403),
    ],
)
def test_student_detail_enforces_tenant_and_object_ownership(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    username: str,
    record_key: str,
    expected_status: int,
) -> None:
    student_id = seeded["students"][record_key]
    response = secure_client.get(
        f"/api/students/{student_id}",
        headers=auth_headers(username),
    )

    assert response.status_code == expected_status
    if expected_status == 200:
        assert response.json()["id"] == student_id


@pytest.mark.parametrize(
    ("username", "method", "record_key", "expected_status"),
    [
        ("admin-a", "PUT", "self_b", 403),
        ("teacher-a", "PUT", "self_b", 403),
        ("admin-a", "DELETE", "self_b", 403),
        ("teacher-a", "PUT", "peer_a", 403),
        ("student-a", "PUT", "self_a", 403),
        ("teacher-a", "PUT", "self_a", 200),
    ],
)
def test_student_mutations_enforce_tenant_role_and_assignment(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    update_payload: dict[str, Any],
    username: str,
    method: str,
    record_key: str,
    expected_status: int,
) -> None:
    student_id = seeded["students"][record_key]
    response = secure_client.request(
        method,
        f"/api/students/{student_id}",
        headers=auth_headers(username),
        json=update_payload if method == "PUT" else None,
    )

    assert response.status_code == expected_status


@pytest.mark.parametrize(
    ("extra_fields", "expected_status"),
    [
        ({"tenant_id": 2}, 422),
        ({"assigned_teacher_id": 7}, 400),
        ({"user_id": 8}, 400),
    ],
)
def test_student_creation_rejects_spoofed_tenant_or_foreign_links(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    student_payload: dict[str, Any],
    extra_fields: dict[str, int],
    expected_status: int,
) -> None:
    payload = {**student_payload, **extra_fields}
    if "assigned_teacher_id" in extra_fields:
        payload["assigned_teacher_id"] = seeded["users"]["teacher_b"]
    if "user_id" in extra_fields:
        payload["user_id"] = seeded["users"]["student_b"]

    response = secure_client.post(
        "/api/students",
        headers=auth_headers("admin-a"),
        json=payload,
    )

    assert response.status_code == expected_status
