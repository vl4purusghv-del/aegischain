"""Risk-роутер."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.deps import DB, CurrentUser
from app.schemas import RiskRequest, RiskResult
from app.services.assessment_service import get_assessment_service
from app.services.threat_intel import get_threat_intel

router = APIRouter(prefix="/risk", tags=["Risk"])


@router.post("/assess", response_model=RiskResult)
async def assess(payload: RiskRequest, db: DB, user: CurrentUser):
    service = get_assessment_service()
    return await service.assess(db, payload, owner_id=user.id)


@router.post("/batch", response_model=list[RiskResult])
async def assess_batch(payloads: list[RiskRequest], db: DB, user: CurrentUser):
    if not payloads:
        return []
    if len(payloads) > 50:
        from fastapi import HTTPException
        raise HTTPException(400, "Max 50 transactions per batch")
    service = get_assessment_service()
    return [await service.assess(db, p, owner_id=user.id) for p in payloads]


@router.post("/check-addresses")
async def check_addresses(addresses: list[str], user: CurrentUser):
    intel = get_threat_intel().intel
    out = []
    for addr in addresses[:200]:
        rec = intel.classify(addr)
        out.append({
            "address": addr,
            "known": rec is not None,
            "category": rec["category"] if rec else None,
            "label": rec.get("label") if rec else None,
            "severity": rec["severity"] if rec else 0.0,
        })
    return {"results": out}
