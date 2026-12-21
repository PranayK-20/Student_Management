"""Initialize PostgreSQL database, tables, and seed multi-tenant demo data."""

from __future__ import annotations

import hashlib
import os
import secrets
from urllib.parse import urlparse, urlunparse

import psycopg
from dotenv import load_dotenv
from sqlalchemy import create_engine, text

load_dotenv()

DEFAULT_DB_URL = "postgresql+psycopg://postgres:postgres@localhost:5432/student_management_db"


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    iterations = 100_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def ensure_database_exists(sqlalchemy_url: str) -> None:
    """Create the target PostgreSQL database if it does not already exist."""
    raw_url = sqlalchemy_url.replace("postgresql+psycopg://", "postgresql://", 1)
    parsed = urlparse(raw_url)
    db_name = parsed.path.lstrip("/")
    if not db_name:
        raise ValueError("DATABASE_URL must include a database name.")

    admin_url = urlunparse(parsed._replace(path="/postgres"))
    with psycopg.connect(admin_url, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db_name,))
            if cur.fetchone() is None:
                cur.execute(f'CREATE DATABASE "{db_name}"')
                print(f"[init_db] Created database '{db_name}'.")
            else:
                print(f"[init_db] Database '{db_name}' already exists.")


def init_schema_and_seed() -> None:
    db_url = os.getenv("DATABASE_URL", DEFAULT_DB_URL)
    ensure_database_exists(db_url)

    from secure_app.database import Base
    import secure_app.models  # noqa: F401 - registers ORM models on Base.metadata

    engine = create_engine(db_url, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    print("[init_db] Tables created / verified.")

    with engine.begin() as conn:
        # 1. Tenants (3 colleges from roadmap)
        tenants = [
            (1, "ABC College", "ABC"),
            (2, "XYZ College", "XYZ"),
            (3, "PQR College", "PQR"),
        ]
        for tid, name, code in tenants:
            conn.execute(
                text(
                    """
                    INSERT INTO tenants (id, college_name, code)
                    VALUES (:id, :name, :code)
                    ON CONFLICT (id) DO NOTHING
                    """
                ),
                {"id": tid, "name": name, "code": code},
            )
        conn.execute(
            text("SELECT setval(pg_get_serial_sequence('tenants', 'id'), COALESCE((SELECT MAX(id) FROM tenants), 1))")
        )

        # 2. Roles
        roles = [
            (1, "Admin", "College administrator with full tenant student, user, and organization management"),
            (2, "Teacher", "Teaching staff able to view tenant students and update assigned student records"),
            (3, "Student", "Student able to view their own academic record"),
        ]
        for rid, name, desc in roles:
            conn.execute(
                text(
                    """
                    INSERT INTO roles (id, name, description)
                    VALUES (:id, :name, :desc)
                    ON CONFLICT (id) DO NOTHING
                    """
                ),
                {"id": rid, "name": name, "desc": desc},
            )
        conn.execute(
            text("SELECT setval(pg_get_serial_sequence('roles', 'id'), COALESCE((SELECT MAX(id) FROM roles), 1))")
        )

        # 3. Demo Users (password for all demo users: Password@123)
        demo_pw_hash = hash_password("Password@123")
        users = [
            # ABC College (Tenant 1)
            (101, "rahul", "rahul@abccollege.edu", "Rahul Sharma", 1, 1),
            (102, "amit", "amit@abccollege.edu", "Amit Verma", 2, 1),
            (103, "priya", "priya@abccollege.edu", "Priya Nair", 3, 1),
            (105, "sneha", "sneha@abccollege.edu", "Sneha Kulkarni", 3, 1),
            # XYZ College (Tenant 2)
            (104, "karan", "karan@xyzcollege.edu", "Karan Mehta", 1, 2),
            (106, "meera", "meera@xyzcollege.edu", "Meera Iyer", 2, 2),
            (107, "rohan", "rohan@xyzcollege.edu", "Rohan Das", 3, 2),
            # PQR College (Tenant 3)
            (108, "vikram", "vikram@pqrcollege.edu", "Vikram Singh", 1, 3),
            (109, "neha", "neha@pqrcollege.edu", "Neha Joshi", 2, 3),
            (110, "arjun", "arjun@pqrcollege.edu", "Arjun Patel", 3, 3),
        ]
        for uid, uname, email, fname, rid, tid in users:
            conn.execute(
                text(
                    """
                    INSERT INTO users (id, username, email, full_name, password_hash, role_id, tenant_id, is_active)
                    VALUES (:id, :uname, :email, :fname, :pwh, :rid, :tid, TRUE)
                    ON CONFLICT (username) DO NOTHING
                    """
                ),
                {
                    "id": uid,
                    "uname": uname,
                    "email": email,
                    "fname": fname,
                    "pwh": demo_pw_hash,
                    "rid": rid,
                    "tid": tid,
                },
            )
        conn.execute(
            text("SELECT setval(pg_get_serial_sequence('users', 'id'), COALESCE((SELECT MAX(id) FROM users), 1))")
        )

        # 4. Demo Student Records
        students = [
            (1, 103, 1, 102, "ABC-2026-001", "Priya Nair", "priya@abccollege.edu", "Computer Science", 3, 8.9, "+91-9876543210", "Assigned to Prof. Amit Verma"),
            (2, 105, 1, 102, "ABC-2026-002", "Sneha Kulkarni", "sneha@abccollege.edu", "Information Technology", 2, 8.4, "+91-9876543211", "Honors track student"),
            (3, None, 1, None, "ABC-2026-003", "Devika Rao", "devika@abccollege.edu", "Electronics", 1, 7.8, "+91-9876543212", "Unassigned teacher record"),
            (4, 107, 2, 106, "XYZ-2026-001", "Rohan Das", "rohan@xyzcollege.edu", "Mechanical Engineering", 4, 8.2, "+91-9876543220", "Final year project group A"),
            (5, None, 2, 106, "XYZ-2026-002", "Ananya Sen", "ananya@xyzcollege.edu", "Computer Science", 2, 9.1, "+91-9876543221", "Merit scholarship holder"),
            (6, 110, 3, 109, "PQR-2026-001", "Arjun Patel", "arjun@pqrcollege.edu", "Data Science", 3, 8.7, "+91-9876543230", "AI research lab assistant"),
            (7, None, 3, 109, "PQR-2026-002", "Kavya Menon", "kavya@pqrcollege.edu", "Civil Engineering", 1, 7.9, "+91-9876543231", "First year orientation completed"),
        ]
        for sid, uid, tid, teacher_id, roll, fname, email, dept, yr, gpa, phone, notes in students:
            conn.execute(
                text(
                    """
                    INSERT INTO students (
                        id, user_id, tenant_id, assigned_teacher_id, roll_number,
                        full_name, email, department, year, gpa, phone, notes, version
                    )
                    VALUES (
                        :id, :uid, :tid, :teacher_id, :roll,
                        :fname, :email, :dept, :yr, :gpa, :phone, :notes, 1
                    )
                    ON CONFLICT (tenant_id, roll_number) DO NOTHING
                    """
                ),
                {
                    "id": sid,
                    "uid": uid,
                    "tid": tid,
                    "teacher_id": teacher_id,
                    "roll": roll,
                    "fname": fname,
                    "email": email,
                    "dept": dept,
                    "yr": yr,
                    "gpa": gpa,
                    "phone": phone,
                    "notes": notes,
                },
            )
        conn.execute(
            text("SELECT setval(pg_get_serial_sequence('students', 'id'), COALESCE((SELECT MAX(id) FROM students), 1))")
        )

    print("[init_db] Seed data inserted (3 colleges, 3 roles, 10 users, 7 student records).")
    print("[init_db] Demo password for all seeded accounts: Password@123")


if __name__ == "__main__":
    init_schema_and_seed()
