from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    ("field", "changed_value", "stale_value"),
    [
        ("full_name", "First writer's name", "Second writer's name"),
        ("email", "first.writer@example.test", "second.writer@example.test"),
        ("department", "Physics", "Biology"),
        ("year", 4, 5),
        ("gpa", 9.1, 9.4),
        ("notes", "First writer's notes", "Second writer's notes"),
    ],
)
def test_second_writer_with_stale_version_gets_conflict_without_overwriting(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    update_payload: dict[str, Any],
    field: str,
    changed_value: Any,
    stale_value: Any,
) -> None:
    student_id = seeded["students"]["self_a"]
    first_write = {**update_payload, field: changed_value}
    first_response = secure_client.put(
        f"/api/students/{student_id}",
        headers=auth_headers("admin-a"),
        json=first_write,
    )
    assert first_response.status_code == 200
    assert first_response.json()["version"] == 2

    stale_write = {**update_payload, field: stale_value}
    stale_response = secure_client.put(
        f"/api/students/{student_id}",
        headers=auth_headers("admin-a"),
        json=stale_write,
    )

    assert stale_response.status_code == 409
    current = secure_client.get(
        f"/api/students/{student_id}",
        headers=auth_headers("admin-a"),
    ).json()
    assert current["version"] == 2
    assert current[field] == changed_value


@pytest.mark.parametrize(
    ("field", "changed_value"),
    [
        ("full_name", "Changed Name"),
        ("email", "changed.email@example.test"),
        ("department", "Engineering"),
        ("gpa", 9.0),
    ],
)
def test_successful_update_increments_version(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    update_payload: dict[str, Any],
    field: str,
    changed_value: Any,
) -> None:
    payload = {**update_payload, field: changed_value}
    response = secure_client.put(
        f"/api/students/{seeded['students']['self_a']}",
        headers=auth_headers("admin-a"),
        json=payload,
    )

    assert response.status_code == 200
    assert response.json()["version"] == 2
    assert response.json()[field] == changed_value


@pytest.mark.parametrize(
    ("version", "expected_status"),
    [
        (0, 422),
        (None, 422),
    ],
)
def test_update_requires_a_valid_client_version(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    update_payload: dict[str, Any],
    version: int | None,
    expected_status: int,
) -> None:
    payload = dict(update_payload)
    if version is None:
        payload.pop("version")
    else:
        payload["version"] = version

    response = secure_client.put(
        f"/api/students/{seeded['students']['self_a']}",
        headers=auth_headers("admin-a"),
        json=payload,
    )

    assert response.status_code == expected_status
