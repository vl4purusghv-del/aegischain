"""AegisChain — приватные платежи (stealth + shielded)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from app.api.deps import CurrentUser
from app.services.chain_service import UNIT
from app.services.privacy_service import get_privacy_service

router = APIRouter(prefix="/privacy", tags=["Privacy"])


class DepositReq(BaseModel):
    stealth_id: str
    amount: float = Field(gt=0, description="Сумма в AEG")


class SpendReq(BaseModel):
    stealth_id: str
    index: int = Field(ge=0)


@router.post("/stealth", status_code=status.HTTP_201_CREATED)
async def new_stealth(user: CurrentUser):
    return get_privacy_service().new_stealth(user.id)


@router.get("/pool")
async def pool_info():
    return get_privacy_service().pool_info()


@router.post("/deposit")
async def deposit(payload: DepositReq, user: CurrentUser):
    try:
        return get_privacy_service().deposit(payload.stealth_id, round(payload.amount * UNIT), user.id)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except PermissionError as e:
        raise HTTPException(403, str(e))


@router.get("/notes/{stealth_id}")
async def notes(stealth_id: str, user: CurrentUser):
    try:
        return get_privacy_service().list_notes(stealth_id, user.id)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except PermissionError as e:
        raise HTTPException(403, str(e))


@router.post("/spend")
async def spend(payload: SpendReq, user: CurrentUser):
    try:
        return get_privacy_service().spend(payload.stealth_id, payload.index, user.id)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except PermissionError as e:
        raise HTTPException(403, str(e))


class ConfCommitReq(BaseModel):
    amount: float = Field(gt=0)


@router.post("/confidential/commit")
async def conf_commit(payload: ConfCommitReq, user: CurrentUser):
    return await run_in_threadpool(get_privacy_service().conf_commit, round(payload.amount * UNIT))


@router.post("/confidential/verify")
async def conf_verify(payload: dict, user: CurrentUser):
    try:
        return await run_in_threadpool(get_privacy_service().conf_verify, payload)
    except (KeyError, ValueError) as e:
        raise HTTPException(400, str(e))


class ConfBatchReq(BaseModel):
    amounts: list[float] = Field(min_length=1, max_length=8)


@router.post("/confidential/commit-batch")
async def conf_commit_batch(payload: ConfBatchReq, user: CurrentUser):
    amounts = [round(a * UNIT) for a in payload.amounts]
    return await run_in_threadpool(get_privacy_service().conf_commit_batch, amounts)


@router.post("/confidential/verify-batch")
async def conf_verify_batch(payload: dict, user: CurrentUser):
    try:
        return await run_in_threadpool(get_privacy_service().conf_verify_batch, payload.get("items", []))
    except (KeyError, ValueError) as e:
        raise HTTPException(400, str(e))
