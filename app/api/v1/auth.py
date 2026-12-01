"""Auth-роутер: регистрация, логин, refresh, профиль."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, status
from jose import JWTError
from sqlalchemy import select

from app import security
from app.api.deps import DB, CurrentUser
from app.config import settings
from app.models import AuditLog, User, UserRole
from app.schemas import (
    RefreshRequest,
    TokenPair,
    UserLogin,
    UserOut,
    UserRegister,
)

router = APIRouter(prefix="/auth", tags=["Auth"])


def _token_pair(user: User) -> TokenPair:
    return TokenPair(
        access_token=security.create_access_token(str(user.id), user.role),
        refresh_token=security.create_refresh_token(str(user.id)),
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(payload: UserRegister, db: DB):
    existing = await db.execute(select(User).where(User.email == payload.email.lower()))
    if existing.scalar_one_or_none():
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")

    user = User(
        email=payload.email.lower(),
        hashed_password=security.hash_password(payload.password),
        full_name=payload.full_name,
        role=UserRole.USER.value,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    db.add(AuditLog(user_id=user.id, action="register"))
    await db.commit()
    return user


@router.post("/login", response_model=TokenPair)
async def login(payload: UserLogin, db: DB):
    result = await db.execute(select(User).where(User.email == payload.email.lower()))
    user = result.scalar_one_or_none()
    if user is None or not security.verify_password(payload.password, user.hashed_password):
        db.add(AuditLog(user_id=user.id if user else None, action="login_failed"))
        await db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account disabled")

    user.last_login_at = datetime.now(timezone.utc)
    db.add(AuditLog(user_id=user.id, action="login"))
    await db.commit()
    return _token_pair(user)


@router.post("/refresh", response_model=TokenPair)
async def refresh(payload: RefreshRequest, db: DB):
    try:
        claims = security.decode_token(payload.refresh_token, "refresh")
    except JWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    user = await db.get(User, int(claims["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User inactive")
    return _token_pair(user)


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser):
    return user
