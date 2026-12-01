"""
AI Crypto Shield — Assessment Service
Обёртка над движком риска: обогащение threat-intel, сохранение, алерты.
"""

from __future__ import annotations

import json

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, RiskAssessmentRecord, TrackedWallet
from app.schemas import RiskRequest, RiskResult
from app.services.threat_intel import get_threat_intel
from core.risk_engine import RiskEngine, TransactionContext


class AssessmentService:
    """Оценивает риск и сохраняет результаты."""

    def __init__(self):
        self.engine = RiskEngine()
        self.intel = get_threat_intel()

    async def assess(
        self,
        db: AsyncSession,
        req: RiskRequest,
        owner_id: int | None = None,
    ) -> RiskResult:
        # Обогащение threat-intel
        dest = self.intel.intel.classify(req.to_address, req.chain)
        ctx = TransactionContext(
            from_address=req.from_address,
            to_address=req.to_address,
            value_eth=req.value_eth,
            chain=req.chain,
            gas_price_gwei=req.gas_price_gwei,
            data=req.data,
            to_is_mixer=bool(dest and dest["category"] == "mixer"),
            to_is_sanctioned=bool(dest and dest["category"] == "sanctioned"),
            to_is_darknet=bool(dest and dest["category"] == "darknet"),
        )

        result = self.engine.assess(ctx)

        # Сохранение
        record = RiskAssessmentRecord(
            assessment_id=result.assessment_id,
            from_address=req.from_address.lower(),
            to_address=req.to_address.lower(),
            chain=req.chain,
            value_eth=req.value_eth,
            risk_score=result.risk_score,
            risk_level=result.risk_level.value,
            flags_json=json.dumps(result.flags_triggered),
            verdict="BLOCK" if result.should_block else "APPROVE",
            blocked=result.should_block,
        )
        db.add(record)

        # Алерт при высоком риске
        if result.should_block and owner_id is not None:
            db.add(Alert(
                owner_id=owner_id,
                level="critical" if result.risk_level.value == "critical" else "warn",
                title=f"High-risk transaction to {req.to_address[:10]}...",
                body=result.recommendation,
            ))
            import asyncio
            from app.services.events import notify
            asyncio.create_task(notify(
                owner_id,
                "critical" if result.risk_level.value == "critical" else "warn",
                f"High-risk transaction ({result.risk_level.value.upper()})",
                f"To {req.to_address} · {req.value_eth} ETH\n{result.recommendation}",
            ))

        await db.flush()

        return RiskResult(
            assessment_id=result.assessment_id,
            risk_score=result.risk_score,
            risk_level=result.risk_level.value,
            flags=result.flags_triggered,
            details=result.flags_details,
            recommendation=result.recommendation,
            should_block=result.should_block,
            requires_2fa=result.requires_2fa,
        )


_service: AssessmentService | None = None


def get_assessment_service() -> AssessmentService:
    global _service
    if _service is None:
        _service = AssessmentService()
    return _service
