"""Alerts- и API-keys-роутеры."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app import security
from app.api.deps import DB, CurrentUser, RequireAdmin
from app.models import Alert, ApiKey, AuditLog
from app.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyOut, AlertOut

alerts_router = APIRouter(prefix="/alerts", tags=["Alerts"])
keys_router = APIRouter(prefix="/api-keys", tags=["API Keys"])


@alerts_router.get("", response_model=list[AlertOut])
async def list_alerts(db: DB, user: CurrentUser, unread_only: bool = False):
    stmt = select(Alert).where(Alert.owner_id == user.id).order_by(Alert.created_at.desc()).limit(100)
    if unread_only:
        stmt = stmt.where(Alert.is_read.is_(False))
    result = await db.execute(stmt)
    return list(result.scalars().all())


@alerts_router.post("/{alert_id}/read", status_code=status.HTTP_204_NO_CONTENT)
async def mark_read(alert_id: int, db: DB, user: CurrentUser):
    alert = await db.get(Alert, alert_id)
    if alert is None or alert.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
    alert.is_read = True
    await db.commit()


@keys_router.post("", response_model=ApiKeyCreated, status_code=status.HTTP_201_CREATED)
async def create_key(payload: ApiKeyCreate, db: DB, user: CurrentUser):
    full_key, prefix, hashed = security.generate_api_key()
    key = ApiKey(
        owner_id=user.id,
        name=payload.name,
        prefix=prefix,
        hashed_key=hashed,
        scopes=payload.scopes,
    )
    db.add(key)
    await db.commit()
    await db.refresh(key)
    return ApiKeyCreated(
        id=key.id, name=key.name, prefix=key.prefix,
        is_active=key.is_active, created_at=key.created_at, full_key=full_key,
    )


@keys_router.get("", response_model=list[ApiKeyOut])
async def list_keys(db: DB, user: CurrentUser):
    result = await db.execute(select(ApiKey).where(ApiKey.owner_id == user.id))
    return list(result.scalars().all())


@keys_router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_key(key_id: int, db: DB, user: CurrentUser):
    key = await db.get(ApiKey, key_id)
    if key is None or key.owner_id != user.id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Key not found")
    key.is_active = False
    await db.commit()


@alerts_router.get("/audit/logs")
async def audit_logs(db: DB, admin: RequireAdmin, limit: int = 100):
    result = await db.execute(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(limit, 500)))
    return [
        {"id": a.id, "user_id": a.user_id, "action": a.action, "ip": a.ip,
         "created_at": a.created_at.isoformat()}
        for a in result.scalars().all()
    ]
