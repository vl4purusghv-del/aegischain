"""
AI Crypto Shield — Phishing Service (persistence + threat-intel)
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

from sqlalchemy.ext.asyncio import AsyncSession

from app.models import PhishingRecord
from app.schemas import PhishingCheck, PhishingResult
from app.services.threat_intel import get_threat_intel
from ml.phishing_detector import PhishingDetector


class PhishingService:
    def __init__(self):
        self.detector = PhishingDetector()
        self.intel = get_threat_intel()

    async def check(self, db: AsyncSession, req: PhishingCheck) -> PhishingResult:
        result = self.detector.analyze_url(req.url)
        factors = list(result.risk_factors)
        verdict = result.is_phishing
        confidence = result.confidence

        try:
            domain = (urlparse(req.url if "://" in req.url else f"https://{req.url}").netloc).split(":")[0]
        except Exception:
            domain = ""

        # Проверка контента
        if req.check_content and req.html_content:
            content = self.detector.analyze_content(req.html_content, req.url)
            factors.extend(content["details"])
            if content["risk_score"] > confidence:
                confidence = content["risk_score"]
            verdict = verdict or content["risk_score"] > 0.4

        # Известный фишинг-домен
        if domain and self.intel.intel.is_phishing_domain(domain):
            verdict = True
            confidence = max(confidence, 0.98)
            factors.append("Domain in threat-intel blacklist")

        db.add(PhishingRecord(
            url=req.url,
            domain=domain,
            is_phishing=verdict,
            confidence=confidence,
            target_brand=result.target_brand,
            factors_json=json.dumps(factors),
        ))
        await db.flush()

        return PhishingResult(
            url=result.url,
            is_phishing=verdict,
            confidence=round(confidence, 4),
            risk_factors=factors,
            recommendation=result.recommendation,
            target_brand=result.target_brand,
        )


_service: PhishingService | None = None


def get_phishing_service() -> PhishingService:
    global _service
    if _service is None:
        _service = PhishingService()
    return _service
