"""AegisChain — сетевой слой (пиры, anti-eclipse, gossip)."""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.api.deps import CurrentUser
from chain.p2p import manager

router = APIRouter(prefix="/network", tags=["Network"])


class PeerReq(BaseModel):
    url: str = Field(min_length=8)
    direction: str = "out"


@router.get("/peers")
async def peers():
    return {
        "outbound": manager.outbound_count(),
        "inbound": manager.inbound_count(),
        "subnets": manager.subnet_count(),
        "healthy": manager.healthy(),
        "peers": [
            {"url": p.url, "direction": p.direction, "subnet": p.subnet,
             "failures": p.failures, "banned": p.banned}
            for p in manager.peers.values()
        ],
    }


@router.get("/health")
async def health():
    return {"healthy": manager.healthy(),
            "min_outbound": 4, "min_subnets": 3,
            "outbound": manager.outbound_count(), "subnets": manager.subnet_count()}


@router.get("/observer")
async def observer_status():
    from app.agents.observer import observer
    return observer.status()


@router.post("/peers")
async def add_peer(payload: PeerReq, user: CurrentUser):
    ok, detail = manager.add(payload.url, payload.direction)
    return {"ok": ok, "detail": detail}


@router.delete("/peers")
async def remove_peer(url: str, user: CurrentUser):
    manager.remove(url)
    return {"ok": True}
