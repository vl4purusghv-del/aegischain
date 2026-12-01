"""Shield-роутер: комплексная проверка."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import DB, CurrentUser
from app.schemas import ShieldRequest, ShieldResult
from app.services.shield_service import get_shield_service

router = APIRouter(prefix="/shield", tags=["Shield"])


@router.post("", response_model=ShieldResult)
async def shield(payload: ShieldRequest, db: DB, user: CurrentUser):
    return await get_shield_service().protect(db, payload, owner_id=user.id)
