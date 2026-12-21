"""Permissive Pydantic schemas for the Vulnerable App (insufficient input validation)."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


# VULNERABILITY (Input Validation):
# - No email format verification
# - Allows empty/whitespace names and departments
# - No numeric bounds on year or GPA
# - No length limits on text fields
# - Allows arbitrary role selection during registration


class RegisterRequest(BaseModel):
    username: str
    email: str
    full_name: str
    password: str
    tenant_id: int
    role: str = "Student"


class LoginRequest(BaseModel):
    username: str
    password: str


class TenantCreate(BaseModel):
    college_name: str
    code: str


class TenantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    college_name: str
    code: str
    created_at: datetime


class StudentCreate(BaseModel):
    roll_number: str
    full_name: str
    email: str
    department: str
    year: int = 1
    gpa: float = 0.0
    phone: str = ""
    notes: str = ""
    user_id: int | None = None
    assigned_teacher_id: int | None = None
    tenant_id: int | None = None


class StudentUpdate(BaseModel):
    full_name: str
    email: str
    department: str
    year: int = 1
    gpa: float = 0.0
    phone: str = ""
    notes: str = ""
    assigned_teacher_id: int | None = None
    version: int | None = None


class StudentOut(BaseModel):
    id: int
    user_id: int | None
    tenant_id: int
    college_name: str
    assigned_teacher_id: int | None
    assigned_teacher_name: str | None
    roll_number: str
    full_name: str
    email: str
    department: str
    year: int
    gpa: float
    phone: str
    notes: str
    version: int
    created_at: datetime
    updated_at: datetime


class UserAssignRequest(BaseModel):
    tenant_id: int
    role: str


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    tenant_id: int
    college_name: str
    is_active: bool
    created_at: datetime
