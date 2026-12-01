"""AegisChain — транзакции с гибридной подписью и защитой от атак."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from chain.errors import TxValidationError
from chain.hashing import hash_hex
from chain.keys import HybridKeypair, HybridPublicKey, address_from_pubkeys

ZERO_ADDRESS = "aegis1" + "0" * 40


@dataclass
class Transaction:
    sender: str
    recipient: str
    amount: int          # в минимальных единицах (1 AEG = 10^8)
    fee: int
    nonce: int
    chain_id: str
    timestamp: float = field(default_factory=time.time)
    memo: str = ""
    commitment: str = ""   # commit-reveal против фронтраннинга

    # заполняется подписью
    ed_pub: str = ""
    mss_root: str = ""
    signature: dict | None = None

    # ---------------- канонизация ----------------

    def signing_payload(self) -> bytes:
        """Канонический детерминированный payload (без подписи)."""
        s = "|".join([
            "AEGIS-TX-v1", self.chain_id, self.sender, self.recipient,
            str(self.amount), str(self.fee), str(self.nonce),
            f"{self.timestamp:.6f}", self.memo, self.commitment,
        ])
        return s.encode()

    def txid(self) -> str:
        """txid исключает сигнатуры (защита от malleability)."""
        return hash_hex(b"AEGIS-TXID-v1", self.signing_payload())

    # ---------------- подпись ----------------

    def sign(self, kp: HybridKeypair) -> "Transaction":
        if kp.address != self.sender:
            raise TxValidationError("key does not match sender")
        self.ed_pub = kp.ed_pub.hex()
        self.mss_root = kp.mss_root.hex()
        self.signature = kp.sign(self.signing_payload())
        return self

    def verify(self) -> bool:
        if not self.signature or not self.ed_pub or not self.mss_root:
            return False
        try:
            ed_pub = bytes.fromhex(self.ed_pub)
            root = bytes.fromhex(self.mss_root)
        except ValueError:
            return False
        if address_from_pubkeys(ed_pub, root) != self.sender:
            return False
        return HybridPublicKey(ed_pub, root, self.sender).verify(self.signing_payload(), self.signature)

    # ---------------- commit-reveal ----------------

    def set_commit(self, secret: str) -> "Transaction":
        self.commitment = hash_hex(b"AEGIS-COMMIT-v1", secret.encode())
        return self

    def reveal(self, secret: str) -> bool:
        if not self.commitment:
            return True
        return self.commitment == hash_hex(b"AEGIS-COMMIT-v1", secret.encode())

    # ---------------- (де)сериализация ----------------

    def to_dict(self) -> dict:
        return {
            "sender": self.sender, "recipient": self.recipient,
            "amount": self.amount, "fee": self.fee, "nonce": self.nonce,
            "chain_id": self.chain_id, "timestamp": self.timestamp,
            "memo": self.memo, "commitment": self.commitment,
            "ed_pub": self.ed_pub, "mss_root": self.mss_root,
            "signature": self.signature, "txid": self.txid(),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Transaction":
        return cls(
            sender=d["sender"], recipient=d["recipient"], amount=int(d["amount"]),
            fee=int(d["fee"]), nonce=int(d["nonce"]), chain_id=d["chain_id"],
            timestamp=float(d["timestamp"]), memo=d.get("memo", ""),
            commitment=d.get("commitment", ""), ed_pub=d.get("ed_pub", ""),
            mss_root=d.get("mss_root", ""), signature=d.get("signature"),
        )
