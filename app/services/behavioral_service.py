"""AI Crypto Shield — Behavioral Service."""

from __future__ import annotations

from core.behavioral_auth import BehavioralAuth, KeystrokeEvent, MouseEvent
from app.schemas import BehavioralEnroll, BehavioralVerify, BehavioralResult


class BehavioralService:
    def __init__(self):
        self.auth = BehavioralAuth()

    def enroll(self, req: BehavioralEnroll) -> dict:
        ks = [KeystrokeEvent(**e.model_dump()) for e in req.keystroke_events]
        ms = [MouseEvent(**m.model_dump()) for m in req.mouse_events]
        profile = self.auth.build_profile(req.user_id, ks, ms)
        return {
            "user_id": req.user_id,
            "samples_collected": profile.total_samples,
            "confidence": round(profile.confidence_score, 4),
            "is_ready": profile.confidence_score >= 0.8,
        }

    def verify(self, req: BehavioralVerify) -> BehavioralResult:
        ks = [KeystrokeEvent(**e.model_dump()) for e in req.keystroke_events]
        ms = [MouseEvent(**m.model_dump()) for m in req.mouse_events]
        result = self.auth.verify(req.user_id, ks, ms)
        return BehavioralResult(
            verified=result.verified,
            confidence=result.confidence,
            reason=result.reason,
            scores=result.scores,
        )


_service: BehavioralService | None = None


def get_behavioral_service() -> BehavioralService:
    global _service
    if _service is None:
        _service = BehavioralService()
    return _service
