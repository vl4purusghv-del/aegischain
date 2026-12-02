"""AegisChain — сетевой слой (пиры, anti-eclipse, gossip)."""

from __future__ import annotations

from urllib.parse import urlparse

from fastapi import APIRouter
from pydantic import BaseModel, Field, field_validator

from app.api.deps import NodeToken
from chain.p2p import manager

router = APIRouter(prefix="/network", tags=["Network"])


class PeerReq(BaseModel):
    url: str = Field(min_length=8)
    direction: str = "out"

    @field_validator("url")
    @classmethod
    def _url(cls, v: str) -> str:
        p = urlparse(v.strip())
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError("peer url must be http(s)://host[:port]")
        port = f":{p.port}" if p.port else ""
        return f"{p.scheme}://{p.hostname}{port}"

    @field_validator("direction")
    @classmethod
    def _dir(cls, v: str) -> str:
        if v not in ("in", "out"):
            raise ValueError("direction must be 'in' or 'out'")
        return v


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
async def add_peer(payload: PeerReq, _nt: NodeToken):
    ok, detail = manager.add(payload.url, payload.direction)
    return {"ok": ok, "detail": detail}


@router.delete("/peers")
async def remove_peer(url: str, _nt: NodeToken):
    manager.remove(url)
    return {"ok": True}
