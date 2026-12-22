from __future__ import annotations

from collections.abc import Callable, Iterator
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.orm import Session, joinedload, sessionmaker

from secure_app import database as secure_database
from secure_app import main as secure_main
from secure_app import models as secure_models
from secure_app import security as secure_security

PASSWORD = "Password@123"


def _make_database(
    tmp_path: Path,
    base: type,
) -> tuple[Any, sessionmaker[Session]]:
    database_path = tmp_path / "security-tests.sqlite3"
    engine = create_engine(
        URL.create("sqlite", database=str(database_path)),
        connect_args={"check_same_thread": False},
    )
    base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    return engine, factory


def _override_database(
    app: FastAPI,
    dependency: Callable[..., Iterator[Session]],
    factory: sessionmaker[Session],
) -> Callable[[], Iterator[Session]]:
    def override() -> Iterator[Session]:
        with factory() as db:
            yield db

    app.dependency_overrides[dependency] = override
    return override


@pytest.fixture(scope="session")
def password_hash() -> str:
    return secure_security.hash_password(PASSWORD)


@pytest.fixture
def secure_database_bundle(tmp_path: Path) -> Iterator[dict[str, Any]]:
    engine, factory = _make_database(tmp_path, secure_models.Base)
    try:
        yield {"engine": engine, "factory": factory}
    finally:
        engine.dispose()


@pytest.fixture
def postgres_database_bundle() -> Iterator[dict[str, Any]]:
    configured_url = os.getenv("TEST_DATABASE_URL")
    if not configured_url:
        pytest.skip("Set TEST_DATABASE_URL to enable local PostgreSQL integration tests.")

    url = make_url(configured_url)
    if url.drivername != "postgresql+psycopg":
        pytest.fail("TEST_DATABASE_URL must use the postgresql+psycopg driver.")
    if url.host not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("PostgreSQL integration tests are restricted to a local database host.")
    if not url.database or not url.database.lower().endswith("_test"):
        pytest.fail("TEST_DATABASE_URL database name must end with '_test'.")

    schema = f"pytest_{uuid4().hex}"
    admin_engine = create_engine(url, pool_pre_ping=True)
    with admin_engine.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))

    engine = create_engine(
        url,
        connect_args={"options": f"-csearch_path={schema}"},
        pool_pre_ping=True,
    )
    try:
        secure_models.Base.metadata.create_all(engine)
        yield {
            "engine": engine,
            "factory": sessionmaker(
                bind=engine,
                autoflush=False,
                expire_on_commit=False,
            ),
        }
    finally:
        engine.dispose()
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


@pytest.fixture
def secure_client(secure_database_bundle: dict[str, Any]) -> Iterator[TestClient]:
    app = secure_main.app
    dependency = secure_database.get_db
    override = _override_database(app, dependency, secure_database_bundle["factory"])
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(dependency, None)


@pytest.fixture
def seeded(secure_database_bundle: dict[str, Any], password_hash: str) -> dict[str, Any]:
    models = secure_models
    with secure_database_bundle["factory"]() as db:
        roles = {
            name: models.Role(name=name, description=f"{name} test role")
            for name in ("Admin", "Teacher", "Student")
        }
        tenants = {
            "a": models.Tenant(college_name="Alpha College", code="ALPHA"),
            "b": models.Tenant(college_name="Beta College", code="BETA"),
        }
        db.add_all([*roles.values(), *tenants.values()])
        db.flush()

        user_specs = {
            "admin_a": ("admin-a", "Admin", "a"),
            "teacher_a": ("teacher-a", "Teacher", "a"),
            "teacher_a_other": ("teacher-a-other", "Teacher", "a"),
            "student_a": ("student-a", "Student", "a"),
            "peer_a": ("peer-a", "Student", "a"),
            "admin_b": ("admin-b", "Admin", "b"),
            "teacher_b": ("teacher-b", "Teacher", "b"),
            "student_b": ("student-b", "Student", "b"),
        }
        users = {}
        for key, (username, role_name, tenant_key) in user_specs.items():
            user = models.User(
                username=username,
                email=f"{username}@example.test",
                full_name=f"Test {username}",
                password_hash=password_hash,
                role=roles[role_name],
                tenant=tenants[tenant_key],
                is_active=True,
            )
            users[key] = user
            db.add(user)
        db.flush()

        student_specs = {
            "self_a": ("student_a", "a", "teacher_a", "ALPHA-001"),
            "peer_a": ("peer_a", "a", "teacher_a_other", "ALPHA-002"),
            "self_b": ("student_b", "b", "teacher_b", "BETA-001"),
        }
        students = {}
        for key, (user_key, tenant_key, teacher_key, roll_number) in student_specs.items():
            student = models.Student(
                user_id=users[user_key].id,
                tenant_id=tenants[tenant_key].id,
                assigned_teacher_id=users[teacher_key].id,
                roll_number=roll_number,
                full_name=f"Student {roll_number}",
                email=f"{roll_number.lower()}@example.test",
                department="Computing",
                year=2,
                gpa=8.0,
                phone="",
                notes="Seeded test record",
                version=1,
            )
            students[key] = student
            db.add(student)

        db.commit()
        return {
            "users": {key: user.id for key, user in users.items()},
            "students": {key: student.id for key, student in students.items()},
            "tenants": {key: tenant.id for key, tenant in tenants.items()},
        }


@pytest.fixture
def postgres_client(
    postgres_database_bundle: dict[str, Any],
) -> Iterator[TestClient]:
    app = secure_main.app
    dependency = secure_database.get_db
    _override_database(app, dependency, postgres_database_bundle["factory"])
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(dependency, None)


@pytest.fixture
def postgres_seeded(
    postgres_database_bundle: dict[str, Any],
    password_hash: str,
) -> dict[str, Any]:
    models = secure_models
    with postgres_database_bundle["factory"]() as db:
        admin_role = models.Role(name="Admin", description="Admin test role")
        teacher_role = models.Role(name="Teacher", description="Teacher test role")
        student_role = models.Role(name="Student", description="Student test role")
        tenant = models.Tenant(college_name="Concurrent Test College", code="CTEST")
        db.add_all([admin_role, teacher_role, student_role, tenant])
        db.flush()

        admin = models.User(
            username="concurrent-admin",
            email="concurrent-admin@example.test",
            full_name="Concurrent Test Admin",
            password_hash=password_hash,
            role=admin_role,
            tenant=tenant,
            is_active=True,
        )
        teacher = models.User(
            username="concurrent-teacher",
            email="concurrent-teacher@example.test",
            full_name="Concurrent Test Teacher",
            password_hash=password_hash,
            role=teacher_role,
            tenant=tenant,
            is_active=True,
        )
        db.add_all([admin, teacher])
        db.flush()

        student = models.Student(
            tenant_id=tenant.id,
            assigned_teacher_id=teacher.id,
            roll_number="CTEST-001",
            full_name="Concurrent Test Student",
            email="concurrent-student@example.test",
            department="Computing",
            year=2,
            gpa=8.0,
            phone="",
            notes="PostgreSQL concurrency fixture",
            version=1,
        )
        db.add(student)
        db.commit()
        return {
            "admin_id": admin.id,
            "student_id": student.id,
            "tenant_id": tenant.id,
        }


@pytest.fixture
def postgres_auth_headers(
    postgres_database_bundle: dict[str, Any],
) -> Callable[[str], dict[str, str]]:
    def make_headers(username: str) -> dict[str, str]:
        with postgres_database_bundle["factory"]() as db:
            user = db.scalar(
                select(secure_models.User)
                .options(
                    joinedload(secure_models.User.role),
                    joinedload(secure_models.User.tenant),
                )
                .where(secure_models.User.username == username)
            )
            assert user is not None, f"Unknown PostgreSQL test user: {username}"
            token, _, _ = secure_security.create_access_token(db, user)
            return {"Authorization": f"Bearer {token}"}

    return make_headers


@pytest.fixture
def auth_headers(
    secure_database_bundle: dict[str, Any],
) -> Callable[[str], dict[str, str]]:
    token_cache: dict[str, str] = {}

    def make_headers(username: str) -> dict[str, str]:
        if username not in token_cache:
            with secure_database_bundle["factory"]() as db:
                user = db.scalar(
                    select(secure_models.User)
                    .options(
                        joinedload(secure_models.User.role),
                        joinedload(secure_models.User.tenant),
                    )
                    .where(secure_models.User.username == username)
                )
                assert user is not None, f"Unknown seeded user: {username}"
                token, _, _ = secure_security.create_access_token(db, user)
                token_cache[username] = token
        return {"Authorization": f"Bearer {token_cache[username]}"}

    return make_headers


@pytest.fixture
def student_payload() -> dict[str, Any]:
    return {
        "roll_number": "NEW-001",
        "full_name": "New Student",
        "email": "new.student@example.test",
        "department": "Computing",
        "year": 1,
        "gpa": 7.5,
        "phone": "",
        "notes": "",
    }


@pytest.fixture
def update_payload() -> dict[str, Any]:
    return {
        "full_name": "Updated Student",
        "email": "updated.student@example.test",
        "department": "Mathematics",
        "year": 3,
        "gpa": 8.5,
        "phone": "",
        "notes": "Updated through the API",
        "version": 1,
    }


@pytest.fixture
def vulnerable_database_bundle(tmp_path: Path) -> Iterator[dict[str, Any]]:
    from vulnerable_app import models

    engine, factory = _make_database(tmp_path, models.Base)
    try:
        yield {"engine": engine, "factory": factory}
    finally:
        engine.dispose()


@pytest.fixture
def vulnerable_client(
    vulnerable_database_bundle: dict[str, Any],
) -> Iterator[TestClient]:
    from vulnerable_app import database, main

    app = main.app
    dependency = database.get_db
    _override_database(app, dependency, vulnerable_database_bundle["factory"])
    try:
        with TestClient(app) as client:
            yield client
    finally:
        app.dependency_overrides.pop(dependency, None)


@pytest.fixture
def vulnerable_seeded(
    vulnerable_database_bundle: dict[str, Any],
    password_hash: str,
) -> dict[str, Any]:
    from vulnerable_app import models

    with vulnerable_database_bundle["factory"]() as db:
        roles = {
            name: models.Role(name=name, description=f"{name} test role")
            for name in ("Admin", "Teacher", "Student")
        }
        tenants = {
            "a": models.Tenant(college_name="Alpha College", code="ALPHA"),
            "b": models.Tenant(college_name="Beta College", code="BETA"),
        }
        db.add_all([*roles.values(), *tenants.values()])
        db.flush()

        users = {}
        for key, username, role_name, tenant_key in (
            ("admin_a", "admin-a", "Admin", "a"),
            ("teacher_a", "teacher-a", "Teacher", "a"),
            ("student_a", "student-a", "Student", "a"),
            ("student_b", "student-b", "Student", "b"),
        ):
            user = models.User(
                username=username,
                email=f"{username}@example.test",
                full_name=f"Test {username}",
                password_hash=password_hash,
                role=roles[role_name],
                tenant=tenants[tenant_key],
                is_active=True,
            )
            users[key] = user
            db.add(user)
        db.flush()

        students = {}
        for key, user_key, tenant_key, roll_number in (
            ("self_a", "student_a", "a", "ALPHA-001"),
            ("self_b", "student_b", "b", "BETA-001"),
        ):
            student = models.Student(
                user_id=users[user_key].id,
                tenant_id=tenants[tenant_key].id,
                roll_number=roll_number,
                full_name=f"Student {roll_number}",
                email=f"{roll_number.lower()}@example.test",
                department="Computing",
                year=2,
                gpa=8.0,
                phone="",
                notes="Seeded comparison record",
                version=1,
            )
            students[key] = student
            db.add(student)

        db.commit()
        return {
            "users": {key: user.id for key, user in users.items()},
            "students": {key: student.id for key, student in students.items()},
            "tenants": {key: tenant.id for key, tenant in tenants.items()},
        }


@pytest.fixture
def vulnerable_auth_headers(
    vulnerable_database_bundle: dict[str, Any],
) -> Callable[[str], dict[str, str]]:
    from vulnerable_app import models, security

    token_cache: dict[str, str] = {}

    def make_headers(username: str) -> dict[str, str]:
        if username not in token_cache:
            with vulnerable_database_bundle["factory"]() as db:
                user = db.scalar(
                    select(models.User)
                    .options(joinedload(models.User.role), joinedload(models.User.tenant))
                    .where(models.User.username == username)
                )
                assert user is not None, f"Unknown seeded user: {username}"
                token, _, _ = security.create_access_token(db, user)
                token_cache[username] = token
        return {"Authorization": f"Bearer {token_cache[username]}"}

    return make_headers
