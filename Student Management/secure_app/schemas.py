"""Strict Pydantic v2 schemas for input validation in the Secure App."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
USERNAME_REGEX = re.compile(r"^[A-Za-z0-9_.-]{3,50}$")
ROLL_REGEX = re.compile(r"^[A-Za-z0-9-]{2,40}$")
CODE_REGEX = re.compile(r"^[A-Za-z0-9]{2,20}$")
PHONE_REGEX = re.compile(r"^[0-9+\-\s()]{0,30}$")


def _clean_text(value: str, field_name: str, min_len: int = 1, max_len: int = 120) -> str:
    cleaned = value.strip()
    if len(cleaned) < min_len:
        raise ValueError(f"{field_name} must be at least {min_len} characters and not blank.")
    if len(cleaned) > max_len:
        raise ValueError(f"{field_name} must not exceed {max_len} characters.")
    return cleaned


def _validate_email(value: str) -> str:
    cleaned = value.strip().lower()
    if len(cleaned) > 255 or not EMAIL_REGEX.match(cleaned):
        raise ValueError("Invalid email address format.")
    return cleaned


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=50)
    email: str = Field(..., max_length=255)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    tenant_id: int = Field(..., ge=1)
    role: Literal["Admin", "Teacher", "Student"] = "Student"

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not USERNAME_REGEX.match(cleaned):
            raise ValueError("Username must be 3-50 characters using letters, numbers, '.', '_', or '-'.")
        return cleaned

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email(v)

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: str) -> str:
        return _clean_text(v, "Full name", min_len=2, max_len=120)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("Password cannot be blank.")
        return v


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def clean_username(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not cleaned:
            raise ValueError("Username or email is required.")
        return cleaned


class TenantCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    college_name: str = Field(..., min_length=2, max_length=150)
    code: str = Field(..., min_length=2, max_length=20)

    @field_validator("college_name")
    @classmethod
    def check_college_name(cls, v: str) -> str:
        return _clean_text(v, "College name", min_len=2, max_len=150)

    @field_validator("code")
    @classmethod
    def check_code(cls, v: str) -> str:
        cleaned = v.strip().upper()
        if not CODE_REGEX.match(cleaned):
            raise ValueError("Tenant code must be 2-20 alphanumeric characters.")
        return cleaned


class TenantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    college_name: str
    code: str
    created_at: datetime


class StudentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    roll_number: str = Field(..., min_length=2, max_length=40)
    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., max_length=255)
    department: str = Field(..., min_length=2, max_length=100)
    year: int = Field(..., ge=1, le=6)
    gpa: float = Field(..., ge=0.0, le=10.0)
    phone: str = Field(default="", max_length=30)
    notes: str = Field(default="", max_length=1000)
    user_id: int | None = Field(default=None, ge=1)
    assigned_teacher_id: int | None = Field(default=None, ge=1)

    @field_validator("roll_number")
    @classmethod
    def check_roll(cls, v: str) -> str:
        cleaned = v.strip().upper()
        if not ROLL_REGEX.match(cleaned):
            raise ValueError("Roll number must be 2-40 characters (letters, numbers, hyphens).")
        return cleaned

    @field_validator("full_name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _clean_text(v, "Full name", min_len=2, max_len=120)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email(v)

    @field_validator("department")
    @classmethod
    def check_dept(cls, v: str) -> str:
        return _clean_text(v, "Department", min_len=2, max_len=100)

    @field_validator("phone")
    @classmethod
    def check_phone(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned and not PHONE_REGEX.match(cleaned):
            raise ValueError("Phone contains invalid characters.")
        return cleaned

    @field_validator("notes")
    @classmethod
    def check_notes(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) > 1000:
            raise ValueError("Notes must not exceed 1000 characters.")
        return cleaned


class StudentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., max_length=255)
    department: str = Field(..., min_length=2, max_length=100)
    year: int = Field(..., ge=1, le=6)
    gpa: float = Field(..., ge=0.0, le=10.0)
    phone: str = Field(default="", max_length=30)
    notes: str = Field(default="", max_length=1000)
    assigned_teacher_id: int | None = Field(default=None, ge=1)
    version: int = Field(..., ge=1)

    @field_validator("full_name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _clean_text(v, "Full name", min_len=2, max_len=120)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email(v)

    @field_validator("department")
    @classmethod
    def check_dept(cls, v: str) -> str:
        return _clean_text(v, "Department", min_len=2, max_len=100)

    @field_validator("phone")
    @classmethod
    def check_phone(cls, v: str) -> str:
        cleaned = v.strip()
        if cleaned and not PHONE_REGEX.match(cleaned):
            raise ValueError("Phone contains invalid characters.")
        return cleaned

    @field_validator("notes")
    @classmethod
    def check_notes(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) > 1000:
            raise ValueError("Notes must not exceed 1000 characters.")
        return cleaned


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
    model_config = ConfigDict(extra="forbid")

    tenant_id: int = Field(..., ge=1)
    role: Literal["Admin", "Teacher", "Student"]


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
