"""
AegisChain — гибридные ключи и адреса (Ed25519 + пост-квантовый MSS).

Адрес commitment = SHA3(tag || ed25519_pub || mss_root). Транзакция валидна,
только если проходят ОБЕ подписи. Даже если Ed25519 сломают квантовым
компьютером, MSS (на SHA3) продолжит защищать средства.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from chain import pq_sign
from chain.hashing import merkle_root, sha3

ADDRESS_PREFIX = "aegis1"


def address_from_pubkeys(ed25519_pub: bytes, mss_root: bytes) -> str:
    """Детерминированный адрес из обоих публичных ключей."""
    h = sha3(b"AEGIS-ADDR-v1" + ed25519_pub + mss_root).hex()
    return ADDRESS_PREFIX + h[:40]


def digest_for_signing(payload: bytes) -> bytes:
    """Доменно-разделённый digest, подписываемый обеими схемами."""
    return sha3(b"AEGIS-TX-SIG-v1" + payload)


@dataclass
class HybridKeypair:
    """Гибридная пара ключей."""

    _ed_priv: Ed25519PrivateKey
    _mss: pq_sign.MSSPrivateKey
    ed_pub: bytes
    mss_root: bytes
    address: str
    _used_ed: set = field(default_factory=set)

    @classmethod
    def generate(cls, height: int = pq_sign.HEIGHT) -> "HybridKeypair":
        ed_priv = Ed25519PrivateKey.generate()
        ed_pub = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        mss = pq_sign.MSSPrivateKey.generate(height)
        addr = address_from_pubkeys(ed_pub, mss.root)
        return cls(ed_priv, mss, ed_pub, mss.root, addr)

    # --- подпись ---

    def sign(self, payload: bytes) -> dict:
        digest = digest_for_signing(payload)
        ed_sig = self._ed_priv.sign(digest)
        mss_sig = pq_sign.mss_sign(digest, self._mss)
        return {
            "ed25519": ed_sig.hex(),
            "mss_root": self.mss_root.hex(),
            "mss": mss_sig.to_bytes().hex(),
            "index": mss_sig.index,
        }

    def next_leaf_index(self) -> int:
        return self._mss.next_index

    def exhausted(self) -> bool:
        return self._mss.exhausted()

    def public(self) -> "HybridPublicKey":
        return HybridPublicKey(self.ed_pub, self.mss_root, self.address)

    # --- сериализация приватного ключа (для кошелька на диске) ---

    def export(self) -> dict:
        ed_raw = self._ed_priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        kps = [{"chains": [c.hex() for c in kp.chains]} for kp in self._mss.keypairs]
        return {
            "version": 2,
            "ed25519": ed_raw.hex(),
            "mss_keypairs": kps,
            "next_index": self._mss.next_index,
        }

    @classmethod
    def import_key(cls, data: dict) -> "HybridKeypair":
        ed_priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data["ed25519"]))
        ed_pub = ed_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        kps = [pq_sign.WOTSKeypair([bytes.fromhex(x) for x in k["chains"]])
               for k in data["mss_keypairs"]]
        leaves = [kp.leaf() for kp in kps]
        mss = pq_sign.MSSPrivateKey(
            keypairs=kps, leaves=leaves, root=merkle_root(leaves),
            next_index=data.get("next_index", 0),
        )
        addr = address_from_pubkeys(ed_pub, mss.root)
        return cls(ed_priv, mss, ed_pub, mss.root, addr)


@dataclass
class HybridPublicKey:
    ed_pub: bytes
    mss_root: bytes
    address: str

    def verify(self, payload: bytes, sig: dict) -> bool:
        digest = digest_for_signing(payload)
        # 1) Ed25519
        try:
            Ed25519PublicKey.from_public_bytes(self.ed_pub).verify(
                bytes.fromhex(sig["ed25519"]), digest
            )
        except Exception:
            return False
        # 2) Пост-квантовая MSS
        try:
            mss_sig = pq_sign.MSSSignature.from_bytes(bytes.fromhex(sig["mss"]))
        except Exception:
            return False
        return pq_sign.mss_verify(digest, mss_sig, self.mss_root)
