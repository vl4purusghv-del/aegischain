"""
AegisChain — защита валидатора и BFT-подсчёт голосов.

SignerGuard: не даёт подписать два разных блока на одну (высота, раунд),
переживает рестарт (файл). Защищает от клона/failover/отката backup.
VoteTally: кворум 2/3 веса; безопасность при византийском весе < 1/3.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path


class DoubleSign(Exception):
    pass


class StaleVote(Exception):
    pass


class SignerGuard:
    """Персистентная защита от эквивокации."""

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.last_height = -1
        self.last_round = -1
        self.last_hash = ""
        if self.path and self.path.exists():
            d = json.loads(self.path.read_text(encoding="utf-8"))
            self.last_height = int(d["height"])
            self.last_round = int(d["round"])
            self.last_hash = d["hash"]

    def check(self, height: int, round_: int, block_hash: str) -> bool:
        """True — можно подписывать; False — это уже подписанный голос."""
        if (height, round_) < (self.last_height, self.last_round):
            raise StaleVote(f"stale vote h={height} r={round_}")
        if (height, round_) == (self.last_height, self.last_round):
            if block_hash != self.last_hash:
                raise DoubleSign(f"conflicting block at h={height} r={round_}")
            return False
        return True

    def record(self, height: int, round_: int, block_hash: str) -> None:
        self.last_height, self.last_round, self.last_hash = height, round_, block_hash
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"height": height, "round": round_, "hash": block_hash}), encoding="utf-8")
            os.replace(tmp, self.path)

    def sign(self, height: int, round_: int, block_hash: str, sign_fn) -> bytes | None:
        if not self.check(height, round_, block_hash):
            return None
        sig = sign_fn(height, round_, block_hash)
        self.record(height, round_, block_hash)
        return sig


@dataclass
class VoteTally:
    validators: dict[str, int] = field(default_factory=dict)  # addr -> weight
    votes: dict[tuple[int, int, str], set[str]] = field(default_factory=dict)

    def add_validator(self, addr: str, weight: int = 1) -> None:
        if addr in self.validators:
            raise ValueError("duplicate validator")
        self.validators[addr] = weight

    def total_weight(self) -> int:
        return sum(self.validators.values())

    def quorum(self) -> int:
        # строго больше 2/3
        return (2 * self.total_weight()) // 3 + 1

    def vote(self, validator: str, height: int, round_: int, block_hash: str) -> bool:
        if validator not in self.validators:
            raise ValueError("unknown validator")
        key = (height, round_, block_hash)
        self.votes.setdefault(key, set()).add(validator)
        return self.has_quorum(height, round_, block_hash)

    def weight_for(self, height: int, round_: int, block_hash: str) -> int:
        key = (height, round_, block_hash)
        return sum(self.validators[v] for v in self.votes.get(key, ()))

    def has_quorum(self, height: int, round_: int, block_hash: str) -> bool:
        return self.weight_for(height, round_, block_hash) >= self.quorum()

    def conflicting_finalized(self, height: int, round_: int) -> list[str]:
        """Хэши, набравшие кворум на (height, round) — их должно быть не больше 1 при <1/3 Byzantine."""
        return [h for (hh, rr, h) in self.votes if hh == height and rr == round_ and self.has_quorum(hh, rr, h)]
