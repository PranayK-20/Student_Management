from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
from fastapi.testclient import TestClient

from secure_app import main as secure_main
from secure_app import models as secure_models


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("field", "first_value", "second_value"),
    [
        ("full_name", "Concurrent Writer A", "Concurrent Writer B"),
        ("email", "writer.a@example.test", "writer.b@example.test"),
        ("department", "Physics", "Biology"),
        ("gpa", 9.0, 9.5),
    ],
)
def test_simultaneous_updates_have_one_winner_and_one_conflict(
    postgres_client: TestClient,
    postgres_database_bundle: dict[str, Any],
    postgres_auth_headers: Any,
    postgres_seeded: dict[str, Any],
    field: str,
    first_value: Any,
    second_value: Any,
) -> None:
    barrier = Barrier(2)
    base_payload = {
        "full_name": "Concurrent Update",
        "email": "concurrent.update@example.test",
        "department": "Computing",
        "year": 3,
        "gpa": 8.5,
        "phone": "",
        "notes": "Two writers start from the same version.",
        "version": 1,
    }
    headers = postgres_auth_headers("concurrent-admin")
    url = f"/api/students/{postgres_seeded['student_id']}"

    def submit_update(value: Any) -> int:
        payload = {**base_payload, field: value}
        with TestClient(secure_main.app) as client:
            barrier.wait(timeout=10)
            return client.put(url, headers=headers, json=payload).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(submit_update, (first_value, second_value)))

    assert sorted(responses) == [200, 409]
    with postgres_database_bundle["factory"]() as db:
        student = db.get(secure_models.Student, postgres_seeded["student_id"])
        assert student is not None
        assert student.version == 2
        assert getattr(student, field) in {first_value, second_value}
