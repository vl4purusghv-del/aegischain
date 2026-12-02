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
        self.locked: dict[int, tuple[int, str]] = {}
        self._lock_file = self.dir / "locks.json"
        if self._lock_file.exists():
            try:
                self.locked = {int(k): (int(v[0]), v[1]) for k, v in json.loads(self._lock_file.read_text()).items()}
            except Exception:
                self.locked = {}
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

    def set_round(self, height: int, round_: int) -> int:
        self.rounds[height] = max(self.current_round(height), round_)
        return self.rounds[height]

    def payload(self, height: int, block_hash: str, round_: int, phase: str = "prevote") -> bytes:
        return f"AEGIS-VOTE-v1|{self.chain.chain_id}|{height}|{round_}|{phase}|{block_hash}".encode()

    @staticmethod
    def _rkey(round_: int, phase: str) -> int:
        return round_ * 2 + (1 if phase == "commit" else 0)

    def has_quorum(self, height: int, round_: int, block_hash: str, phase: str) -> bool:
        return self.tally.has_quorum(height, self._rkey(round_, phase), block_hash)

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

    def _persist_locks(self) -> None:
        tmp = self._lock_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({str(k): v for k, v in self.locked.items()}))
        os.replace(tmp, self._lock_file)

    def _lock_effect(self, height: int, round_: int, block_hash: str) -> str:
        """Tendermint-подобная блокировка: не голосуем разные блоки в одном раунде."""
        lk = self.locked.get(height)
        if lk is None or lk[1] == block_hash or round_ > lk[0]:
            self.locked[height] = (round_, block_hash)
            self._persist_locks()
            return block_hash
        return lk[1]

    def own_vote(self, height: int, block_hash: str, round_: int | None = None,
                 phase: str = "prevote") -> dict | None:
        if not self.enabled:
            return None
        r = self.current_round(height) if round_ is None else round_
        block_hash = self._lock_effect(height, r, block_hash)
        self._touch(height)
        eff = self._rkey(r, phase)
        payload = self.payload(height, block_hash, r, phase)
        digest = sha3(payload)
        try:
            if not self.guard.check(height, eff, block_hash):
                return None
        except Exception:
            return None
        sig = self.key.sign(payload)
        self.guard.record(height, eff, block_hash)
        vote = {"height": height, "hash": block_hash, "round": r, "phase": phase,
                "validator": self.key.address, "digest": digest.hex(), "signature": sig}
        self.tally.vote(self.key.address, height, eff, block_hash)
        if phase == "commit":
            self._maybe_finalize(height, block_hash, r)
        return vote

    def receive(self, vote: dict) -> dict:
        v = vote.get("validator")
        if v not in self.registry:
            return {"ok": False, "error": "unknown validator"}
        h, bh = int(vote["height"]), vote["hash"]
        r = int(vote.get("round", 0))
        phase = vote.get("phase", "prevote")
        eff = self._rkey(r, phase)
        self._touch(h)
        if not self.registry[v].verify(self.payload(h, bh, r, phase), vote["signature"]):
            return {"ok": False, "error": "bad signature"}
        if r > self.current_round(h):
            self.rounds[h] = r
        self.tally.vote(v, h, eff, bh)
        if phase == "prevote" and self.tally.has_quorum(h, eff, bh):
            lk = self.locked.get(h)
            if lk is None or r >= lk[0]:
                self.locked[h] = (r, bh)
                self._persist_locks()
        if phase == "commit":
            finalized = self._maybe_finalize(h, bh, r)
        else:
            finalized = False
        return {
            "ok": True, "round": r, "phase": phase,
            "weight": self.tally.weight_for(h, eff, bh),
            "quorum": self.tally.has_quorum(h, eff, bh),
            "prevote_quorum": phase == "prevote" and self.tally.has_quorum(h, eff, bh),
            "finalized": finalized,
        }

    def _maybe_finalize(self, height: int, block_hash: str, round_: int) -> bool:
        if not self.tally.has_quorum(height, self._rkey(round_, "commit"), block_hash):
            return False
        return self.chain.force_finalize(block_hash)

    def status(self) -> dict:
        tip = self.chain.best_block()
        r = self.current_round(tip.header.height)
        return {
            "enabled": self.enabled,
            "validators": len(self.registry),
            "total_weight": self.tally.total_weight() if self.registry else 0,
            "quorum": self.tally.quorum() if self.registry else 0,
            "finalized_height": self.chain.finalized_height(),
            "tip_height": tip.header.height,
            "round": r,
            "prevote_weight": self.tally.weight_for(tip.header.height, self._rkey(r, "prevote"), tip.hash()),
            "commit_weight": self.tally.weight_for(tip.header.height, self._rkey(r, "commit"), tip.hash()),
            "locked": self.locked.get(tip.header.height, (None, None))[1],
        }

    async def broadcast(self, vote: dict, peers: list[str]) -> None:
        headers = {"X-Node-Token": os.getenv("NODE_TOKEN", "")}

        async def push(p: str):
            try:
                async with httpx.AsyncClient(timeout=5) as c:
                    await c.post(p.rstrip("/") + "/api/v1/chain/vote", json=vote, headers=headers)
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
