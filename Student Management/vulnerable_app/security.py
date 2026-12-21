"""Intentionally flawed authentication, RBAC, and token lifecycle for Vulnerable App."""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import jwt
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from .database import get_db
from .models import SessionToken, User

ROOT_DIR = Path(__file__).resolve().parent.parent
load_dotenv(ROOT_DIR / ".env")

JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-student-mgmt-secret-key-2026-change-in-prod")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))

bearer_scheme = HTTPBearer(auto_error=False)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    iterations = 100_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${dk.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_str, salt, hex_digest = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
    except ValueError:
        return False

    dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt.encode("utf-8"), iterations)
    return secrets.compare_digest(dk.hex(), hex_digest)


def create_access_token(db: Session, user: User) -> tuple[str, datetime, str]:
    now = utcnow()
    expires_at = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    jti = uuid.uuid4().hex

    session_row = SessionToken(
        user_id=user.id,
        tenant_id=user.tenant_id,
        token_jti=jti,
        issued_at=now,
        expires_at=expires_at,
        revoked=False,
    )
    db.add(session_row)
    db.commit()

    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role.name,
        "tenant_id": user.tenant_id,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token, expires_at, jti


def revoke_token(db: Session, jti: str) -> None:
    session_row = db.scalar(select(SessionToken).where(SessionToken.token_jti == jti))
    if session_row and not session_row.revoked:
        session_row.revoked = True
        session_row.revoked_at = utcnow()
        db.commit()


def decode_and_validate_token(token: str, db: Session) -> tuple[User, dict]:
    """
    VULNERABILITY (Token Lifecycle):
    1. Disables expiration verification (`verify_exp: False`) -> accepts expired tokens.
    2. Does not verify `sessions_tokens.revoked` -> logged-out tokens remain valid.
    """
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
            options={"verify_exp": False},
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc

    user_id_raw = payload.get("sub")
    if not user_id_raw:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed token payload.")

    user = db.scalar(
        select(User)
        .options(joinedload(User.role), joinedload(User.tenant))
        .where(User.id == int(user_id_raw))
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found.")

    return user, payload


def get_current_auth(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> tuple[User, dict]:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Bearer authentication token.",
        )
    return decode_and_validate_token(credentials.credentials, db)


def get_current_user(auth: tuple[User, dict] = Depends(get_current_auth)) -> User:
    return auth[0]


def require_roles(*allowed_roles: str) -> Callable[[Request, User], User]:
    """
    VULNERABILITY (RBAC):
    Trusts client-controlled `X-Role` header override if supplied, allowing role spoofing.
    """

    def _checker(request: Request, current_user: User = Depends(get_current_user)) -> User:
        effective_role = request.headers.get("X-Role") or current_user.role.name
        if effective_role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required role: {', '.join(allowed_roles)}.",
            )
        return current_user

    return _checker
