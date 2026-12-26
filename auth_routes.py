
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from secure_app.database import get_db
from secure_app.models import User
from secure_app.security import (
    get_current_user,
    hash_password,
    verify_password
)

from auth_password_module.schemas import ChangePasswordRequest


router = APIRouter(
    prefix="/api/auth",
    tags=["Password Management"]
)


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Verify current password
    if not verify_password(
        payload.current_password,
        current_user.password_hash
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect."
        )

    # Hash the new password
    current_user.password_hash = hash_password(
        payload.new_password
    )

    # Save password with rollback protection
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Password update failed."
        )

    return {
        "message": "Password updated successfully."
    }
