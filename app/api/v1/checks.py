"""Phishing-, audit-, anomaly-, behavioral-роутеры и прочее."""

from __future__ import annotations

from fastapi import APIRouter, Query
from starlette.concurrency import run_in_threadpool

from app.api.deps import DB, CurrentUser
from app.schemas import (
    AnomalyOut,
    AnomalyScan,
    AuditRequest,
    AuditResult,
    BehavioralEnroll,
    BehavioralResult,
    BehavioralVerify,
    PhishingCheck,
    PhishingResult,
)
from app.services.anomaly_service import get_anomaly_service
from app.services.audit_service import get_audit_service
from app.services.behavioral_service import get_behavioral_service
from app.services.phishing_service import get_phishing_service

phishing_router = APIRouter(prefix="/phishing", tags=["Phishing"])
audit_router = APIRouter(prefix="/audit", tags=["Audit"])
anomaly_router = APIRouter(prefix="/anomaly", tags=["Anomaly"])
behavioral_router = APIRouter(prefix="/behavioral", tags=["Behavioral"])


@phishing_router.post("/check", response_model=PhishingResult)
async def check_phishing(payload: PhishingCheck, db: DB, user: CurrentUser):
    return await get_phishing_service().check(db, payload)


@audit_router.post("/contract", response_model=AuditResult)
async def audit_contract(payload: AuditRequest, user: CurrentUser):
    return await run_in_threadpool(get_audit_service().audit, payload)


@anomaly_router.post("/scan", response_model=list[AnomalyOut])
async def scan_wallet(payload: AnomalyScan, user: CurrentUser):
    return get_anomaly_service().scan(payload)


@behavioral_router.post("/enroll")
async def enroll_behavior(payload: BehavioralEnroll, user: CurrentUser):
    return get_behavioral_service().enroll(payload)


@behavioral_router.post("/verify", response_model=BehavioralResult)
async def verify_behavior(payload: BehavioralVerify, user: CurrentUser):
    return get_behavioral_service().verify(payload)
