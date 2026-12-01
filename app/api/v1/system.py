"""Health и системные эндпоинты."""

from __future__ import annotations

import time

from fastapi import APIRouter

from app.config import settings

router = APIRouter(tags=["System"])
_start = time.time()


@router.get("/health")
async def health():
    return {
        "status": "ok",
        "version": settings.VERSION,
        "uptime_seconds": round(time.time() - _start, 1),
    }


@router.get("/stats")
async def stats():
    return {
        "app": settings.APP_NAME,
        "version": settings.VERSION,
        "env": settings.APP_ENV,
        "modules": [
            "risk_engine", "phishing_detector", "smart_contract_auditor",
            "anomaly_detector", "behavioral_auth", "tx_classifier",
        ],
        "integrations": {
            "etherscan": bool(settings.ETHERSCAN_API_KEY),
            "tenderly": bool(settings.TENDERLY_API_KEY),
            "telegram": bool(settings.TELEGRAM_BOT_TOKEN),
        },
    }
