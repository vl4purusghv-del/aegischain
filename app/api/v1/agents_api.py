"""AegisChain — API ИИ-команды безопасности (autoheal + tx sentinel)."""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.agents.security_agents import patch_team, tx_sentinel
from app.api.deps import CurrentUser
from app.services.chain_service import get_chain_service

router = APIRouter(prefix="/agents", tags=["AI Agents"])


class HealReq(BaseModel):
    source_code: str = Field(min_length=1, max_length=500_000)
    language: str = "solidity"
    contract_name: str = "Contract"


class TxInspectReq(BaseModel):
    sender: str = Field(min_length=6)
    nonce: int = Field(ge=0)
    fee: int = Field(ge=0)
    chain_id: str = "aegis-mainnet-1"
    commitment: str = ""


@router.post("/autoheal")
async def autoheal(payload: HealReq, user: CurrentUser):
    """Команда агентов находит и заклеивает дыры, возвращает diff и прирост score."""
    report = patch_team.run(payload.source_code, payload.language)
    return report.to_dict()


@router.post("/inspect-tx")
async def inspect_tx(payload: TxInspectReq, user: CurrentUser):
    """Sentinel проверяет транзакцию и выдаёт защитные действия."""
    svc = get_chain_service()
    mempool_nonce = svc.nonce(payload.sender)
    advice = tx_sentinel.inspect(
        mempool_nonce=mempool_nonce, tx_nonce=payload.nonce, fee=payload.fee,
        expected_fee=1_000, chain_id=payload.chain_id,
        expected_chain=svc.chain.chain_id, commitment=payload.commitment,
    )
    return {"severity": advice.severity, "actions": advice.actions, "expected_nonce": mempool_nonce}
