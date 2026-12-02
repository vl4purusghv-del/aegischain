"""
AI Crypto Shield — FastAPI dependencies (auth, DB, rate limit).
"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import security
from app.config import settings
from app.database import get_db
from app.models import ApiKey, User, UserRole

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl=f"{settings.API_PREFIX}/auth/login", auto_error=False
)

DB = Annotated[AsyncSession, Depends(get_db)]


# ==================== JWT user ====================

async def _user_from_jwt(token: str, db: AsyncSession) -> User:
    try:
        payload = security.decode_token(token, "access")
    except JWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")

    sub = payload.get("sub")
    if not sub:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token payload")

    user = await db.get(User, int(sub))
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found")
    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "User is disabled")
    return user


async def _user_from_api_key(raw_key: str, db: AsyncSession) -> User:
    from datetime import datetime, timezone

    prefix = raw_key[:12]
    result = await db.execute(select(ApiKey).where(ApiKey.prefix == prefix, ApiKey.is_active))
    candidate = result.scalar_one_or_none()
    if candidate is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key")

    if not security.safe_compare(candidate.hashed_key, security.hash_api_key(raw_key)):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key")

    if candidate.expires_at is not None:
        exp = candidate.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp <= datetime.now(timezone.utc):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API key expired")

    user = await db.get(User, candidate.owner_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API key owner inactive")

    candidate.scopes = candidate.scopes or ""
    user._key_scopes = candidate.scopes
    return user


async def get_current_user(
    request: Request,
    db: DB,
    token: Annotated[str | None, Depends(oauth2_scheme)] = None,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> User:
    """Аутентификация по Bearer JWT или X-API-Key."""
    from datetime import datetime, timezone

    user: User | None = None
    if x_api_key:
        user = await _user_from_api_key(x_api_key, db)
        request.state.auth_method = "key"
    elif token:
        user = await _user_from_jwt(token, db)
        request.state.auth_method = "jwt"

    if user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # scopes API-ключа: мутации требуют write (JWT — полный доступ)
    if request.state.auth_method == "key":
        scopes = {s.strip() for s in (getattr(user, "_key_scopes", "") or "").split(",") if s.strip()}
        if request.method not in ("GET", "HEAD", "OPTIONS") and not scopes & {"write", "admin"}:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "API key lacks 'write' scope")

    # Сброс суточной квоты при наступлении нового дня (UTC)
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    reset_at = user.quota_reset_at
    if reset_at is not None and reset_at.tzinfo is None:
        reset_at = reset_at.replace(tzinfo=timezone.utc)
    if reset_at is None or reset_at <= now:
        user.api_calls_today = 0
        next_midnight = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        user.quota_reset_at = next_midnight

    if user.api_calls_today >= user.api_quota_per_day:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Daily API quota exceeded")
    user.api_calls_today += 1
    await db.commit()

    request.state.user_id = user.id
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(*roles: UserRole):
    async def _checker(user: CurrentUser) -> User:
        if user.role not in {r.value for r in roles} and user.role != UserRole.ADMIN.value:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient privileges")
        return user

    return _checker


RequireAnalyst = Annotated[User, Depends(require_role(UserRole.ANALYST))]
RequireAdmin = Annotated[User, Depends(require_role(UserRole.ADMIN))]


async def require_node_token(
    x_node_token: Annotated[str | None, Header(alias="X-Node-Token")] = None,
) -> None:
    """Опциональная защита P2P-ручек общим токеном узла (если NODE_TOKEN задан)."""
    expected = settings.NODE_TOKEN
    if expected and x_node_token != expected:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid node token")


NodeToken = Annotated[None, Depends(require_node_token)]
