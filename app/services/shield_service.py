"""
AI Crypto Shield — Shield Service (всё-в-одном оркестратор).
"""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.schemas import PhishingCheck, RiskRequest, ShieldRequest, ShieldResult
from app.services.assessment_service import get_assessment_service
from app.services.phishing_service import get_phishing_service


class ShieldService:
    async def protect(self, db: AsyncSession, req: ShieldRequest, owner_id: int | None = None) -> ShieldResult:
        checks: dict = {}
        warnings: list[str] = []
        scores: list[float] = []

        # 1. Риск
        risk = await get_assessment_service().assess(
            db,
            RiskRequest(
                from_address=req.from_address,
                to_address=req.to_address,
                value_eth=req.value_eth,
                chain=req.chain,
                gas_price_gwei=req.gas_price_gwei,
            ),
            owner_id=owner_id,
        )
        checks["risk"] = risk.model_dump()
        scores.append(risk.risk_score)
        if risk.should_block:
            warnings.append(f"Risk: {risk.recommendation}")

        # 2. Фишинг URL
        if req.url:
            ph = await get_phishing_service().check(
                db, PhishingCheck(url=req.url, check_content=bool(req.html_content), html_content=req.html_content)
            )
            checks["phishing"] = ph.model_dump()
            scores.append(ph.confidence)
            if ph.is_phishing:
                warnings.append(f"Phishing: {ph.recommendation}")

        composite = max(scores) if scores else 0.0
        if composite >= 0.85:
            verdict = "BLOCK"
        elif composite >= 0.5 or warnings:
            verdict = "WARN"
        else:
            verdict = "APPROVE"

        return ShieldResult(
            request_id=uuid.uuid4().hex[:12],
            verdict=verdict,
            composite_score=round(composite, 4),
            checks=checks,
            warnings=warnings,
        )


_service: ShieldService | None = None


def get_shield_service() -> ShieldService:
    global _service
    if _service is None:
        _service = ShieldService()
    return _service
