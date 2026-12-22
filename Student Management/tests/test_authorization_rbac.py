from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/auth/me"),
        ("POST", "/api/auth/logout"),
        ("GET", "/api/dashboard/admin"),
        ("GET", "/api/dashboard/teacher"),
        ("GET", "/api/dashboard/student"),
        ("GET", "/api/students"),
        ("GET", "/api/students/1"),
        ("GET", "/api/tenants"),
        ("GET", "/api/teachers"),
        ("GET", "/api/users"),
    ],
)
def test_protected_endpoints_reject_missing_bearer(
    secure_client: TestClient,
    method: str,
    path: str,
) -> None:
    response = secure_client.request(method, path)

    assert response.status_code == 401


@pytest.mark.parametrize(
    ("username", "method", "path", "body"),
    [
        ("teacher-a", "GET", "/api/dashboard/admin", None),
        ("student-a", "GET", "/api/dashboard/admin", None),
        ("teacher-a", "POST", "/api/students", "student"),
        ("student-a", "POST", "/api/students", "student"),
        ("teacher-a", "DELETE", "/api/students/{student_id}", None),
        ("student-a", "DELETE", "/api/students/{student_id}", None),
        ("teacher-a", "GET", "/api/tenants", None),
        ("student-a", "GET", "/api/tenants", None),
        ("teacher-a", "GET", "/api/users", None),
        ("student-a", "GET", "/api/users", None),
    ],
)
def test_admin_only_actions_reject_teacher_and_student_roles(
    secure_client: TestClient,
    auth_headers: Any,
    seeded: dict[str, Any],
    student_payload: dict[str, Any],
    username: str,
    method: str,
    path: str,
    body: str | None,
) -> None:
    resolved_path = path.format(student_id=seeded["students"]["self_a"])
    response = secure_client.request(
        method,
        resolved_path,
        headers=auth_headers(username),
        json=student_payload if body == "student" else None,
    )

    assert response.status_code == 403
