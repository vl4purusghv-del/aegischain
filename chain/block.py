"""AegisChain — блоки и proof-of-work (ASIC-устойчивый, SHA3)."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from chain.errors import BlockValidationError
from chain.hashing import hash_hex, sha3
from chain.transaction import Transaction

GENESIS_PREV = "0" * 64
MAX_TARGET_BITS = 3           # минимальная сложность (devnet)
MAX_DIFFICULTY = int(os.getenv("DEVNET_MAX_DIFFICULTY", "6"))
TARGET_BLOCK_SECONDS = 15
RETARGET_INTERVAL = 10
MAX_FUTURE_DRIFT = 120        # секунд в будущее


@dataclass
class BlockHeader:
    version: int
    height: int
    prev_hash: str
    merkle_root: str
    timestamp: float
    difficulty: int            # целевое число ведущих нулевых бит (hex-nibbles)
    nonce: int
    miner: str
    state_root: str = ""

    def canonical(self) -> bytes:
        return "|".join([
            "AEGIS-BLOCK-v1", str(self.version), str(self.height), self.prev_hash,
            self.merkle_root, f"{self.timestamp:.6f}", str(self.difficulty),
            str(self.nonce), self.miner, self.state_root,
        ]).encode()

    def hash(self) -> str:
        return hash_hex(self.canonical())

    def meets_target(self) -> bool:
        digest = self.hash()
        return digest.startswith("0" * self.difficulty)


@dataclass
class Block:
    header: BlockHeader
    transactions: list[Transaction] = field(default_factory=list)

    # ---------------- идентичность ----------------

    def hash(self) -> str:
        return self.header.hash()

    def merkle_root(self) -> str:
        if not self.transactions:
            return sha3(b"").hex()
        leaves = [sha3(tx.txid().encode()) for tx in self.transactions]
        from chain.hashing import merkle_root as _mr
        return _mr(leaves).hex()

    # ---------------- PoW ----------------

    def mine(self, max_iters: int | None = None) -> "Block":
        """Ищет nonce, удовлетворяющий target."""
        self.header.merkle_root = self.merkle_root()
        self.header.nonce = 0
        it = 0
        while not self.header.meets_target():
            self.header.nonce += 1
            it += 1
            if max_iters is not None and it >= max_iters:
                raise BlockValidationError("mining iteration budget exceeded")
        return self

    def validate_pow(self) -> bool:
        if not self.header.meets_target():
            raise BlockValidationError("proof-of-work target not met")
        return True

    # ---------------- сериализация ----------------

    def to_dict(self) -> dict:
        return {
            "hash": self.hash(),
            "header": {
                "version": self.header.version, "height": self.header.height,
                "prev_hash": self.header.prev_hash, "merkle_root": self.header.merkle_root,
                "timestamp": self.header.timestamp, "difficulty": self.header.difficulty,
                "nonce": self.header.nonce, "miner": self.header.miner,
                "state_root": self.header.state_root,
            },
            "transactions": [tx.to_dict() for tx in self.transactions],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Block":
        h = d["header"]
        header = BlockHeader(
            version=h["version"], height=h["height"], prev_hash=h["prev_hash"],
            merkle_root=h["merkle_root"], timestamp=h["timestamp"],
            difficulty=h["difficulty"], nonce=h["nonce"], miner=h["miner"],
            state_root=h.get("state_root", ""),
        )
        return cls(header, [Transaction.from_dict(t) for t in d.get("transactions", [])])


def retarget(last_difficulty: int, actual_seconds: float, blocks: int) -> int:
    """Пересчёт сложности с ограничением шага (анти time-warp / difficulty bomb)."""
    expected = TARGET_BLOCK_SECONDS * blocks
    if actual_seconds <= 0:
        actual_seconds = 1
    ratio = expected / actual_seconds
    new = round(last_difficulty * ratio)
    new = max(MAX_TARGET_BITS, min(new, last_difficulty * 4, last_difficulty + 8, MAX_DIFFICULTY))
    return new


def median_time_past(timestamps: list[float]) -> float:
    if not timestamps:
        return 0.0
    s = sorted(timestamps)
    return s[len(s) // 2]


def timestamp_ok(ts: float, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    return ts <= now + MAX_FUTURE_DRIFT


def next_timestamp(parent_ts: float) -> float:
    """Строго возрастающая метка относительно родителя (median-time-past-safe)."""
    return max(time.time(), parent_ts + 1)
