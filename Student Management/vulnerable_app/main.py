"""FastAPI application for the VULNERABLE multi-tenant Student Management System."""

from __future__ import annotations

from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from .database import get_db
from .models import Role, Student, Tenant, User, utcnow
from .schemas import (
    LoginRequest,
    RegisterRequest,
    StudentCreate,
    StudentOut,
    StudentUpdate,
    TenantCreate,
    TenantOut,
    UserAssignRequest,
    UserOut,
)
from .security import (
    create_access_token,
    get_current_auth,
    get_current_user,
    hash_password,
    revoke_token,
    verify_password,
)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = FastAPI(
    title="College Student Management System (Vulnerable Edition)",
    description="Intentionally vulnerable multi-tenant FastAPI + PostgreSQL app for local security testing.",
    version="1.0.0-vuln",
)

app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


def _serialize_student(s: Student) -> StudentOut:
    return StudentOut(
        id=s.id,
        user_id=s.user_id,
        tenant_id=s.tenant_id,
        college_name=s.tenant.college_name if s.tenant else "",
        assigned_teacher_id=s.assigned_teacher_id,
        assigned_teacher_name=s.assigned_teacher.full_name if s.assigned_teacher else None,
        roll_number=s.roll_number,
        full_name=s.full_name,
        email=s.email,
        department=s.department,
        year=s.year,
        gpa=s.gpa,
        phone=s.phone,
        notes=s.notes,
        version=s.version,
        created_at=s.created_at,
        updated_at=s.updated_at,
    )


def _serialize_user(u: User) -> UserOut:
    return UserOut(
        id=u.id,
        username=u.username,
        email=u.email,
        full_name=u.full_name,
        role=u.role.name,
        tenant_id=u.tenant_id,
        college_name=u.tenant.college_name if u.tenant else "",
        is_active=u.is_active,
        created_at=u.created_at,
    )


@app.get("/", include_in_schema=False)
def serve_index() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/api/meta")
def get_meta() -> dict:
    return {
        "mode": "vulnerable",
        "label": "Vulnerable Edition",
        "description": "Intentionally vulnerable build with broken RBAC, missing ownership/tenant checks, weak token lifecycle, permissive input validation, and no concurrency conflict detection.",
    }


@app.get("/api/health")
def health_check(db: Session = Depends(get_db)) -> dict:
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "connected", "mode": "vulnerable"}


@app.get("/api/tenants/public", response_model=list[TenantOut])
def list_public_tenants(db: Session = Depends(get_db)) -> list[Tenant]:
    return list(db.scalars(select(Tenant).order_by(Tenant.id)).all())


# ---------------------------------------------------------------------------
# A. Registration, Login & Logout
# ---------------------------------------------------------------------------


@app.post("/api/auth/register", status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)) -> dict:
    # VULNERABILITY (RBAC & Input Validation):
    # Allows self-registration with any client-chosen role (including Admin)
    # and accepts unvalidated email/names/passwords.
    tenant = db.scalar(select(Tenant).where(Tenant.id == payload.tenant_id))
    if tenant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Selected college tenant not found.")

    role = db.scalar(select(Role).where(Role.name == payload.role))
    if role is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role.")

    existing = db.scalar(
        select(User).where(or_(User.username == payload.username, User.email == payload.email))
    )
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username or email already exists.")

    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role_id=role.id,
        tenant_id=tenant.id,
        is_active=True,
    )
    db.add(user)
    db.flush()

    if role.name == "Student":
        student = Student(
            user_id=user.id,
            tenant_id=tenant.id,
            roll_number=f"{tenant.code}-STU-{user.id:04d}",
            full_name=user.full_name,
            email=user.email,
            department="General Studies",
            year=1,
            gpa=0.0,
            phone="",
            notes="Self-registered student account",
            version=1,
        )
        db.add(student)

    db.commit()
    loaded = db.scalar(
        select(User).options(joinedload(User.role), joinedload(User.tenant)).where(User.id == user.id)
    )
    return {"message": "Registration successful.", "user": _serialize_user(loaded)}


@app.post("/api/auth/login")
def login_user(payload: LoginRequest, db: Session = Depends(get_db)) -> dict:
    user = db.scalar(
        select(User)
        .options(joinedload(User.role), joinedload(User.tenant))
        .where(or_(User.username == payload.username, User.email == payload.username))
    )
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    token, expires_at, _ = create_access_token(db, user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at.isoformat(),
        "user": _serialize_user(user),
    }


@app.post("/api/auth/logout")
def logout_user(
    auth: tuple[User, dict] = Depends(get_current_auth),
    db: Session = Depends(get_db),
) -> dict:
    # Marks token revoked in DB, but decode_and_validate_token fails to check it!
    _, payload = auth
    if payload.get("jti"):
        revoke_token(db, payload["jti"])
    return {"message": "Logged out (client token cleared, server check bypassed in vulnerable mode)."}


@app.get("/api/auth/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)) -> UserOut:
    return _serialize_user(current_user)


# ---------------------------------------------------------------------------
# B. Dashboards (Missing RBAC checks)
# ---------------------------------------------------------------------------


@app.get("/api/dashboard/admin")
def admin_dashboard(
    tenant_id: int | None = Query(default=None),
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC): Any logged-in user can access admin dashboard!
    db: Session = Depends(get_db),
) -> dict:
    # VULNERABILITY (Cross-Tenant): Allows viewing stats for any tenant_id
    tid = tenant_id or current_user.tenant_id
    tenant = db.scalar(select(Tenant).where(Tenant.id == tid)) or current_user.tenant
    student_count = db.scalar(select(func.count(Student.id)).where(Student.tenant_id == tid)) or 0
    user_count = db.scalar(select(func.count(User.id)).where(User.tenant_id == tid)) or 0
    teacher_count = (
        db.scalar(
            select(func.count(User.id))
            .join(Role)
            .where(User.tenant_id == tid, Role.name == "Teacher")
        )
        or 0
    )
    avg_gpa = db.scalar(select(func.avg(Student.gpa)).where(Student.tenant_id == tid))
    return {
        "dashboard": "admin",
        "tenant": {
            "id": tenant.id,
            "college_name": tenant.college_name,
            "code": tenant.code,
        },
        "stats": {
            "total_students": student_count,
            "total_users": user_count,
            "total_teachers": teacher_count,
            "average_gpa": round(float(avg_gpa or 0.0), 2),
        },
    }


@app.get("/api/dashboard/teacher")
def teacher_dashboard(
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC): No role restriction
    db: Session = Depends(get_db),
) -> dict:
    tid = current_user.tenant_id
    total_students = db.scalar(select(func.count(Student.id)).where(Student.tenant_id == tid)) or 0
    assigned_students = (
        db.scalar(
            select(func.count(Student.id)).where(
                Student.tenant_id == tid, Student.assigned_teacher_id == current_user.id
            )
        )
        or 0
    )
    return {
        "dashboard": "teacher",
        "tenant": {
            "id": current_user.tenant.id,
            "college_name": current_user.tenant.college_name,
            "code": current_user.tenant.code,
        },
        "stats": {
            "college_students": total_students,
            "assigned_students": assigned_students,
        },
    }


@app.get("/api/dashboard/student")
def student_dashboard(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    own_record = db.scalar(
        select(Student)
        .options(joinedload(Student.tenant), joinedload(Student.assigned_teacher))
        .where(Student.user_id == current_user.id)
    )
    return {
        "dashboard": "student",
        "tenant": {
            "id": current_user.tenant.id,
            "college_name": current_user.tenant.college_name,
            "code": current_user.tenant.code,
        },
        "student_record": _serialize_student(own_record) if own_record else None,
    }


# ---------------------------------------------------------------------------
# C. Student Management (IDOR, Cross-Tenant, Broken RBAC, No Concurrency Control)
# ---------------------------------------------------------------------------


@app.get("/api/students", response_model=list[StudentOut])
def list_students(
    q: str | None = Query(default=None),
    tenant_id: int | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[StudentOut]:
    # VULNERABILITY (Object Ownership & Cross-Tenant):
    # 1. Trusts optional `tenant_id` query parameter, leaking other colleges' students.
    # 2. Does NOT restrict Student role to their own record.
    stmt = (
        select(Student)
        .options(joinedload(Student.tenant), joinedload(Student.assigned_teacher))
        .order_by(Student.id.asc())
    )
    target_tid = tenant_id if tenant_id is not None else current_user.tenant_id
    stmt = stmt.where(Student.tenant_id == target_tid)

    if q and q.strip():
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(
            or_(
                Student.full_name.ilike(pattern),
                Student.roll_number.ilike(pattern),
                Student.department.ilike(pattern),
                Student.email.ilike(pattern),
            )
        )

    rows = db.scalars(stmt).all()
    return [_serialize_student(row) for row in rows]


@app.get("/api/students/{student_id}", response_model=StudentOut)
def get_student(
    student_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> StudentOut:
    # VULNERABILITY (IDOR / Object Ownership & Cross-Tenant):
    # Fetches by client-supplied student_id without checking tenant_id or user_id ownership.
    student = db.scalar(
        select(Student)
        .options(joinedload(Student.tenant), joinedload(Student.assigned_teacher))
        .where(Student.id == student_id)
    )
    if student is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student record not found.")
    return _serialize_student(student)


@app.post("/api/students", response_model=StudentOut, status_code=status.HTTP_201_CREATED)
def create_student(
    payload: StudentCreate,
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC): No Admin check!
    db: Session = Depends(get_db),
) -> StudentOut:
    # VULNERABILITY (Tenant Isolation): Trusts client-supplied tenant_id if given
    tid = payload.tenant_id if payload.tenant_id is not None else current_user.tenant_id

    student = Student(
        user_id=payload.user_id,
        tenant_id=tid,
        assigned_teacher_id=payload.assigned_teacher_id,
        roll_number=payload.roll_number,
        full_name=payload.full_name,
        email=payload.email,
        department=payload.department,
        year=payload.year,
        gpa=payload.gpa,
        phone=payload.phone,
        notes=payload.notes,
        version=1,
    )
    db.add(student)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Duplicate roll number or linked user.",
        ) from exc

    loaded = db.scalar(
        select(Student)
        .options(joinedload(Student.tenant), joinedload(Student.assigned_teacher))
        .where(Student.id == student.id)
    )
    return _serialize_student(loaded)


@app.put("/api/students/{student_id}", response_model=StudentOut)
def update_student(
    student_id: int,
    payload: StudentUpdate,
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC): Any user (even Student) can update!
    db: Session = Depends(get_db),
) -> StudentOut:
    # VULNERABILITY (Object Ownership, Tenant Isolation & Concurrency):
    # - Does not check tenant_id or assigned_teacher_id
    # - Ignores payload.version completely -> silent lost updates under concurrent writes!
    student = db.scalar(select(Student).where(Student.id == student_id))
    if student is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student record not found.")

    student.full_name = payload.full_name
    student.email = payload.email
    student.department = payload.department
    student.year = payload.year
    student.gpa = payload.gpa
    student.phone = payload.phone
    student.notes = payload.notes
    student.assigned_teacher_id = payload.assigned_teacher_id
    student.version = student.version + 1
    student.updated_at = utcnow()
    db.commit()

    updated = db.scalar(
        select(Student)
        .options(joinedload(Student.tenant), joinedload(Student.assigned_teacher))
        .where(Student.id == student_id)
    )
    return _serialize_student(updated)


@app.delete("/api/students/{student_id}")
def delete_student(
    student_id: int,
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC & Cross-Tenant): Any user can delete any student!
    db: Session = Depends(get_db),
) -> dict:
    student = db.scalar(select(Student).where(Student.id == student_id))
    if student is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student record not found.")

    db.delete(student)
    db.commit()
    return {"message": f"Student {student_id} deleted."}


# ---------------------------------------------------------------------------
# D. Tenant & User Management (Broken RBAC & Cross-Tenant Leaks)
# ---------------------------------------------------------------------------


@app.get("/api/tenants", response_model=list[TenantOut])
def list_tenants(
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC): No Admin check
    db: Session = Depends(get_db),
) -> list[Tenant]:
    return list(db.scalars(select(Tenant).order_by(Tenant.id)).all())


@app.post("/api/tenants", response_model=TenantOut, status_code=status.HTTP_201_CREATED)
def create_tenant(
    payload: TenantCreate,
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC): Any user can create tenants
    db: Session = Depends(get_db),
) -> Tenant:
    tenant = Tenant(college_name=payload.college_name, code=payload.code)
    db.add(tenant)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Organization already exists.") from exc
    db.refresh(tenant)
    return tenant


@app.get("/api/teachers")
def list_tenant_teachers(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    # VULNERABILITY (Cross-Tenant): Lists teachers across ALL organizations
    teachers = db.scalars(
        select(User).join(Role).where(Role.name == "Teacher").order_by(User.full_name)
    ).all()
    return [{"id": t.id, "full_name": t.full_name, "username": t.username, "tenant_id": t.tenant_id} for t in teachers]


@app.get("/api/users", response_model=list[UserOut])
def list_users(
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC & Cross-Tenant): Exposes ALL users across ALL colleges!
    db: Session = Depends(get_db),
) -> list[UserOut]:
    users = db.scalars(
        select(User).options(joinedload(User.role), joinedload(User.tenant)).order_by(User.id)
    ).all()
    return [_serialize_user(u) for u in users]


@app.put("/api/users/{user_id}/assign", response_model=UserOut)
def assign_user_organization_and_role(
    user_id: int,
    payload: UserAssignRequest,
    current_user: User = Depends(get_current_user),  # VULNERABILITY (RBAC & Cross-Tenant): Any user can reassign anyone!
    db: Session = Depends(get_db),
) -> UserOut:
    target_user = db.scalar(
        select(User).options(joinedload(User.role), joinedload(User.tenant)).where(User.id == user_id)
    )
    if target_user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    target_tenant = db.scalar(select(Tenant).where(Tenant.id == payload.tenant_id))
    if target_tenant is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target organization not found.")

    target_role = db.scalar(select(Role).where(Role.name == payload.role))
    if target_role is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid role.")

    target_user.tenant_id = target_tenant.id
    target_user.role_id = target_role.id
    db.commit()

    refreshed = db.scalar(
        select(User).options(joinedload(User.role), joinedload(User.tenant)).where(User.id == user_id)
    )
    return _serialize_user(refreshed)
