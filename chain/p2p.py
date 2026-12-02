"""
AegisChain — P2P-слой с anti-eclipse.

Eclipse-атака изолирует узел от честной сети. Защиты:
  • минимум исходящих пиров (нельзя заполнить слоты только входящими);
  • диверсификация по подсетям (не более N пиров из одной /16; минимум подсетей);
  • бан по числу ошибок и по «застрявшим» пирам;
  • случайный выбор для gossip (не детерминированный порядок).

Сетевой транспорт — HTTP; gossip блоков/транзакций best-effort.
"""

from __future__ import annotations

import asyncio
import os
import random
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx

MAX_INBOUND = 32
MAX_OUTBOUND = 16
MIN_OUTBOUND = 4
MAX_PER_SUBNET = 3
MIN_SUBNETS = 3
BAN_THRESHOLD = 5
STALE_SECONDS = 300


def subnet_of(url: str) -> str:
    host = urlparse(url).hostname or url
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(parts[:2])  # /16
    return host.lower()


@dataclass
class Peer:
    url: str
    direction: str  # "in" | "out"
    subnet: str
    added_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    failures: int = 0
    banned: bool = False


class PeerManager:
    def __init__(self):
        self.peers: dict[str, Peer] = {}

    # ---------------- метрики ----------------

    def outbound_count(self) -> int:
        return sum(1 for p in self.peers.values() if p.direction == "out" and not p.banned)

    def inbound_count(self) -> int:
        return sum(1 for p in self.peers.values() if p.direction == "in" and not p.banned)

    def subnet_count(self, peers=None) -> int:
        peers = peers if peers is not None else self.peers.values()
        return len({p.subnet for p in peers if not p.banned})

    def _subnet_size(self, subnet: str) -> int:
        return sum(1 for p in self.peers.values() if p.subnet == subnet and not p.banned)

    # ---------------- управление ----------------

    def add(self, url: str, direction: str = "out") -> tuple[bool, str]:
        url = url.rstrip("/")
        if url in self.peers:
            return False, "already known"
        if direction == "in" and self.inbound_count() >= MAX_INBOUND:
            return False, "inbound full"
        if direction == "out" and self.outbound_count() >= MAX_OUTBOUND:
            return False, "outbound full"
        sub = subnet_of(url)
        # anti-eclipse: не более MAX_PER_SUBNET активных из одной подсети
        if self._subnet_size(sub) >= MAX_PER_SUBNET:
            return False, f"subnet {sub} saturated"
        self.peers[url] = Peer(url=url, direction=direction, subnet=sub)
        return True, "added"

    def remove(self, url: str) -> None:
        self.peers.pop(url.rstrip("/"), None)

    def ban(self, url: str) -> None:
        p = self.peers.get(url.rstrip("/"))
        if p:
            p.banned = True

    def record_success(self, url: str) -> None:
        p = self.peers.get(url.rstrip("/"))
        if p:
            p.last_seen = time.time()
            p.failures = 0

    def record_failure(self, url: str) -> None:
        p = self.peers.get(url.rstrip("/"))
        if p:
            p.failures += 1
            if p.failures >= BAN_THRESHOLD:
                p.banned = True

    def live(self) -> list[Peer]:
        now = time.time()
        return [p for p in self.peers.values() if not p.banned and now - p.last_seen < STALE_SECONDS]

    def healthy(self) -> bool:
        """Достаточно ли связности против eclipse."""
        live = self.live()
        out = sum(1 for p in live if p.direction == "out")
        return out >= MIN_OUTBOUND and self.subnet_count(live) >= MIN_SUBNETS

    def gossip_targets(self, k: int = 8) -> list[Peer]:
        live = self.live()
        out = [p for p in live if p.direction == "out"] or live
        random.shuffle(out)
        return out[:k]

    # ---------------- gossip ----------------

    async def broadcast_block(self, block_dict: dict, k: int = 8) -> dict:
        return await self._broadcast("/api/v1/chain/block", {"tx": block_dict}, k)

    async def broadcast_tx(self, tx_dict: dict, k: int = 8) -> dict:
        return await self._broadcast("/api/v1/chain/tx/raw", {"tx": tx_dict}, k)

    async def _broadcast(self, path: str, payload: dict, k: int) -> dict:
        targets = self.gossip_targets(k)
        sent = failed = 0
        headers = {"X-Node-Token": os.getenv("NODE_TOKEN", "")}

        async def push(p: Peer):
            nonlocal sent, failed
            try:
                async with httpx.AsyncClient(timeout=6) as client:
                    r = await client.post(p.url + path, json=payload, headers=headers)
                if r.status_code < 400:
                    self.record_success(p.url); sent += 1
                else:
                    self.record_failure(p.url); failed += 1
            except httpx.HTTPError:
                self.record_failure(p.url); failed += 1

        if targets:
            await asyncio.gather(*(push(p) for p in targets))
        return {"targets": len(targets), "sent": sent, "failed": failed}


manager = PeerManager()
