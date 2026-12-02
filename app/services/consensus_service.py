"""
AegisChain — сетевые BFT-голоса (devnet).

Каждый узел имеет validator-ключ из своего каталога; набор валидаторов — общий
файл реестра (VALIDATORS_FILE). Прекоммиты подписываются гибридно, защищены
SignerGuard от двойного подписания. При кворуме 2/3 блок финализируется.

Это упрощённая devnet-модель: без view-change, раунды фиксированы.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx

from chain.chain import Chain
from chain.hashing import sha3
from chain.keys import HybridKeypair, HybridPublicKey
from chain.validator import SignerGuard, VoteTally


class ConsensusService:
    def __init__(self, chain: Chain, data_dir: Path):
        self.chain = chain
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.registry: dict[str, HybridPublicKey] = {}
        self.tally = VoteTally()
        self.key: HybridKeypair | None = None
        self.guard = SignerGuard(self.dir / "guard.json")
        self.rounds: dict[int, int] = {}
        self.seen: dict[int, float] = {}
        self._load_registry()
        self._load_key()

    # ---------------- окружение ----------------

    def _load_registry(self) -> None:
        path = os.getenv("VALIDATORS_FILE")
        if not path or not Path(path).exists():
            return
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for v in data:
            pub = HybridPublicKey(bytes.fromhex(v["ed_pub"]), bytes.fromhex(v["mss_root"]), v["address"])
            self.registry[v["address"]] = pub
            self.tally.add_validator(v["address"], int(v.get("weight", 1)))

    def _load_key(self) -> None:
        if not self.registry:
            return
        kf = self.dir / "validator_key.json"
        if kf.exists():
            self.key = HybridKeypair.import_key(json.loads(kf.read_text(encoding="utf-8")))
        else:
            self.key = HybridKeypair.generate(height=6)
            kf.write_text(json.dumps(self.key.export()), encoding="utf-8")

    @property
    def enabled(self) -> bool:
        return bool(self.registry and self.key and self.key.address in self.registry)

    def current_round(self, height: int) -> int:
        return self.rounds.get(height, 0)

    def advance_round(self, height: int) -> int:
        self.rounds[height] = self.current_round(height) + 1
        return self.rounds[height]

    def payload(self, height: int, block_hash: str, round_: int) -> bytes:
        return f"AEGIS-VOTE-v1|{self.chain.chain_id}|{height}|{round_}|{block_hash}".encode()

    # ---------------- proposer / view-change ----------------

    def proposer(self, height: int, round_: int) -> str | None:
        if not self.registry:
            return None
        ordered = sorted(self.registry)
        return ordered[(height + round_) % len(ordered)]

    def is_proposer(self, height: int, round_: int) -> bool:
        return self.key is not None and self.proposer(height, round_) == self.key.address

    def should_view_change(self, height: int, timeout: float = 6.0) -> bool:
        if height <= self.chain.finalized_height():
            return False
        since = self.seen.get(height)
        if since is None:
            self.seen[height] = time.time()
            return False
        return (time.time() - since) >= timeout

    def _touch(self, height: int) -> None:
        self.seen.setdefault(height, time.time())

    # ---------------- голосование ----------------

    def own_vote(self, height: int, block_hash: str, round_: int | None = None) -> dict | None:
        if not self.enabled:
            return None
        r = self.current_round(height) if round_ is None else round_
        self._touch(height)
        payload = self.payload(height, block_hash, r)
        digest = sha3(payload)
        try:
            if not self.guard.check(height, r, block_hash):
                return None
        except Exception:
            return None
        sig = self.key.sign(payload)
        self.guard.record(height, r, block_hash)
        vote = {"height": height, "hash": block_hash, "round": r,
                "validator": self.key.address, "digest": digest.hex(), "signature": sig}
        self.tally.vote(self.key.address, height, r, block_hash)
        self._maybe_finalize(height, block_hash, r)
        return vote

    def receive(self, vote: dict) -> dict:
        v = vote.get("validator")
        if v not in self.registry:
            return {"ok": False, "error": "unknown validator"}
        h, bh = int(vote["height"]), vote["hash"]
        r = int(vote.get("round", 0))
        self._touch(h)
        if not self.registry[v].verify(self.payload(h, bh, r), vote["signature"]):
            return {"ok": False, "error": "bad signature"}
        if r > self.current_round(h):
            self.rounds[h] = r
        self.tally.vote(v, h, r, bh)
        finalized = self._maybe_finalize(h, bh, r)
        return {"ok": True, "round": r, "weight": self.tally.weight_for(h, r, bh),
                "quorum": self.tally.has_quorum(h, r, bh), "finalized": finalized}

    def _maybe_finalize(self, height: int, block_hash: str, round_: int) -> bool:
        if not self.tally.has_quorum(height, round_, block_hash):
            return False
        return self.chain.force_finalize(block_hash)

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "validators": len(self.registry),
            "total_weight": self.tally.total_weight() if self.registry else 0,
            "quorum": self.tally.quorum() if self.registry else 0,
            "finalized_height": self.chain.finalized_height(),
        }

    async def broadcast(self, vote: dict, peers: list[str]) -> None:
        async def push(p: str):
            try:
                async with httpx.AsyncClient(timeout=5) as c:
                    await c.post(p.rstrip("/") + "/api/v1/chain/vote", json=vote)
            except httpx.HTTPError:
                pass
        for p in peers:
            await push(p)


_service: ConsensusService | None = None
_service_data_dir: str | None = None


def get_consensus(chain: Chain, data_dir: Path) -> ConsensusService:
    global _service, _service_data_dir
    if _service is None or str(data_dir) != _service_data_dir:
        _service = ConsensusService(chain, data_dir)
        _service_data_dir = str(data_dir)
    return _service
