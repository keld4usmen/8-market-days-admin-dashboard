
import os
import secrets
import math
from datetime import datetime, timedelta, timezone

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Request,
    Response,
)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from database import get_db
from models import AdminSession, AdminUser, LoginAttempt
from rbac import normalize_role
from security import (
    generate_secure_token,
    hash_password,
    hash_token,
    require_trusted_origin,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

SESSION_COOKIE = "admin_session"
SESSION_DURATION_HOURS = 8
LOGIN_ATTEMPT_LIMIT = 5
LOGIN_ATTEMPT_WINDOW = timedelta(minutes=15)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=1024)


class ChangePasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=12, max_length=1024)

def utc_now():
    return datetime.now(timezone.utc)


def normalize_username(username: str) -> str:
    return username.strip().lower()


def get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host[:45]
    return "unknown"


def normalize_db_datetime(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def get_retry_after(
    db: Session,
    username: str,
    ip_address: str,
    now: datetime,
) -> int | None:
    cutoff = now - LOGIN_ATTEMPT_WINDOW

    db.execute(
        delete(LoginAttempt).where(
            LoginAttempt.attempted_at < cutoff
        )
    )

    username_count = db.scalar(
        select(func.count(LoginAttempt.id)).where(
            LoginAttempt.username == username,
            LoginAttempt.attempted_at >= cutoff,
        )
    ) or 0

    ip_count = db.scalar(
        select(func.count(LoginAttempt.id)).where(
            LoginAttempt.ip_address == ip_address,
            LoginAttempt.attempted_at >= cutoff,
        )
    ) or 0

    if username_count < LOGIN_ATTEMPT_LIMIT and ip_count < LOGIN_ATTEMPT_LIMIT:
        db.commit()
        return None

    if username_count >= LOGIN_ATTEMPT_LIMIT:
        oldest_attempt = db.scalar(
            select(func.min(LoginAttempt.attempted_at)).where(
                LoginAttempt.username == username,
                LoginAttempt.attempted_at >= cutoff,
            )
        )
    else:
        oldest_attempt = db.scalar(
            select(func.min(LoginAttempt.attempted_at)).where(
                LoginAttempt.ip_address == ip_address,
                LoginAttempt.attempted_at >= cutoff,
            )
        )

    db.commit()

    if oldest_attempt is None:
        return None

    oldest_attempt = normalize_db_datetime(oldest_attempt)
    expires_at = oldest_attempt + LOGIN_ATTEMPT_WINDOW
    return max(1, math.ceil((expires_at - now).total_seconds()))


def record_failed_login(
    db: Session,
    username: str,
    ip_address: str,
    now: datetime,
) -> int | None:
    db.add(
        LoginAttempt(
            username=username,
            ip_address=ip_address,
            attempted_at=now,
        )
    )
    db.commit()
    return get_retry_after(db, username, ip_address, now)


def clear_failed_logins(
    db: Session,
    username: str,
) -> None:
    db.execute(
        delete(LoginAttempt).where(
            LoginAttempt.username == username
        )
    )


def get_current_admin(
    request: Request,
    db: Session = Depends(get_db),
):
    token = request.cookies.get(SESSION_COOKIE)

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
        )

    session_record = db.scalar(
        select(AdminSession).where(
            AdminSession.token_hash == hash_token(token)
        )
    )

    if not session_record or session_record.revoked_at:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session.",
        )

    expiry = session_record.expires_at

    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)

    if expiry <= utc_now():
        session_record.revoked_at = utc_now()
        db.commit()

        raise HTTPException(
            status_code=401,
            detail="Session expired. Please log in again.",
        )

    admin = db.get(AdminUser, session_record.admin_id)

    if not admin or not admin.is_active:
        raise HTTPException(
            status_code=401,
            detail="Administrator account is inactive.",
        )

    if normalize_role(admin.role) is None:
        raise HTTPException(
            status_code=401,
            detail="Administrator account has an unsupported role.",
        )

    request.state.admin_session = session_record
    request.state.admin = admin

    return admin


def require_csrf(
    request: Request,
    x_csrf_token: str | None = Header(
        default=None,
        alias="X-CSRF-Token",
    ),
    admin: AdminUser = Depends(get_current_admin),
):
    session_record = getattr(
        request.state,
        "admin_session",
        None,
    )

    if not session_record or not x_csrf_token:
        raise HTTPException(
            status_code=403,
            detail="CSRF verification required.",
        )

    supplied_hash = hash_token(x_csrf_token)

    if not secrets.compare_digest(
        supplied_hash,
        session_record.csrf_token_hash,
    ):
        raise HTTPException(
            status_code=403,
            detail="Invalid CSRF token.",
        )

    return admin


def require_password_changed(
    admin: AdminUser = Depends(get_current_admin),
):
    if admin.must_change_password:
        raise HTTPException(
            status_code=403,
            detail="Password change required before accessing this resource.",
        )

    return admin


def require_password_changed_csrf(
    admin: AdminUser = Depends(require_csrf),
):
    if admin.must_change_password:
        raise HTTPException(
            status_code=403,
            detail="Password change required before accessing this resource.",
        )

    return admin


@router.post("/login")
def login(
    data: LoginRequest,
    response: Response,
    request: Request,
    db: Session = Depends(get_db),
    trusted_origin=Depends(require_trusted_origin),
):
    username = normalize_username(data.username)
    ip_address = get_client_ip(request)
    now = utc_now()

    retry_after = get_retry_after(
        db,
        username,
        ip_address,
        now,
    )
    if retry_after is not None:
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    admin = db.scalar(
        select(AdminUser).where(
            AdminUser.username == username
        )
    )

    password_valid = (
        admin is not None
        and admin.is_active
        and normalize_role(admin.role) is not None
        and verify_password(data.password, admin.password_hash)
    )

    if not password_valid:
        retry_after = record_failed_login(
            db,
            username,
            ip_address,
            now,
        )
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail="Too many login attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password.",
        )

    clear_failed_logins(db, username)

    session_token = generate_secure_token()
    csrf_token = generate_secure_token()

    expires_at = utc_now() + timedelta(
        hours=SESSION_DURATION_HOURS
    )

    new_session = AdminSession(
        admin_id=admin.id,
        token_hash=hash_token(session_token),
        csrf_token_hash=hash_token(csrf_token),
        expires_at=expires_at,
    )

    admin.last_login_at = utc_now()

    db.add(new_session)
    db.commit()

    cookie_secure = (
        os.getenv("COOKIE_SECURE", "false").lower() == "true"
    )

    response.set_cookie(
        key=SESSION_COOKIE,
        value=session_token,
        httponly=True,
        secure=cookie_secure,
        samesite="lax",
        max_age=SESSION_DURATION_HOURS * 60 * 60,
        path="/",
    )

    return {
        "message": "Login successful.",
        "csrf_token": csrf_token,
        "admin": {
            "id": admin.id,
            "username": admin.username,
            "full_name": admin.full_name,
            "role": normalize_role(admin.role),
            "must_change_password": admin.must_change_password,
        },
    }


@router.get("/me")
def get_me(
    admin: AdminUser = Depends(get_current_admin),
):
    return {
        "id": admin.id,
        "username": admin.username,
        "full_name": admin.full_name,
        "role": normalize_role(admin.role),
        "must_change_password": admin.must_change_password,
    }


@router.post("/change-password")
def change_password(
    data: ChangePasswordRequest,
    request: Request,
    admin: AdminUser = Depends(require_csrf),
    db: Session = Depends(get_db),
    trusted_origin=Depends(require_trusted_origin),
):
    if not verify_password(
        data.current_password,
        admin.password_hash,
    ):
        raise HTTPException(
            status_code=400,
            detail="Current password is incorrect.",
        )

    if len(data.new_password) < 12:
        raise HTTPException(
            status_code=400,
            detail="New password must contain at least 12 characters.",
        )

    if verify_password(data.new_password, admin.password_hash):
        raise HTTPException(
            status_code=400,
            detail="Choose a different password.",
        )

    current_session = request.state.admin_session

    admin.password_hash = hash_password(data.new_password)
    admin.must_change_password = False

    other_sessions = db.scalars(
        select(AdminSession).where(
            AdminSession.admin_id == admin.id,
            AdminSession.id != current_session.id,
            AdminSession.revoked_at.is_(None),
        )
    ).all()

    for session in other_sessions:
        session.revoked_at = utc_now()

    db.commit()

    return {
        "message": "Password changed successfully.",
        "must_change_password": False,
    }

    return {
        "id": admin.id,
        "username": admin.username,
        "full_name": admin.full_name,
        "role": admin.role,
        "must_change_password": admin.must_change_password,
    }


@router.get("/csrf")
def refresh_csrf_token(
    request: Request,
    admin: AdminUser = Depends(get_current_admin),
    db: Session = Depends(get_db),
    trusted_origin=Depends(require_trusted_origin),
):
    session_record = request.state.admin_session

    csrf_token = generate_secure_token()
    session_record.csrf_token_hash = hash_token(csrf_token)

    db.commit()

    return {"csrf_token": csrf_token}


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    admin: AdminUser = Depends(require_csrf),
    db: Session = Depends(get_db),
    trusted_origin=Depends(require_trusted_origin),
):
    session_record = request.state.admin_session
    session_record.revoked_at = utc_now()

    db.commit()

    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=os.getenv("COOKIE_SECURE", "false").lower() == "true",
        samesite="lax",
    )

    return {"message": "Logged out successfully."}

