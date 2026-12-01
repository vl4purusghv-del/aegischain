"""
AegisChain — приватные платежи: stealth-адреса и shielded-пул.

Stealth: одноразовый ключ вывода выводится из ECDH(X25519) эфемерного ключа
отправителя и scan-ключа получателя → на цепочке выход не линкуется с адресом.

Shielded: суммы и владение скрыты за коммитментами в Merkle-дереве; при трате
раскрывается нота + путь Меркла и публикуется nullifier (против двойной траты).
Все примитивы — на SHA3/X25519 (пост-квантовые хеши; ECDH — до PQ-KEM в roadmap).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from chain.hashing import merkle_proof, merkle_root, sha3, verify_merkle_proof

NOTE_TAG = b"AEGIS-NOTE-v1"
NULL_TAG = b"AEGIS-NULL-v1"
STEALTH_TAG = b"AEGIS-STEALTH-v1"


# ==================== Stealth ====================

@dataclass
class StealthKeypair:
    priv: X25519PrivateKey
    pub: bytes

    @classmethod
    def generate(cls) -> "StealthKeypair":
        priv = X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(priv, pub)

    def scan_public(self) -> str:
        return self.pub.hex()

    def shared(self, ephemeral_pub: bytes) -> bytes:
        return self.priv.exchange(X25519PublicKey.from_public_bytes(ephemeral_pub))


def make_stealth_output(recipient_scan_pub: bytes) -> tuple[bytes, bytes]:
    """
    Отправитель создаёт одноразовый выход.
    Возвращает (ephemeral_pub, one_time_tag).
    """
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_scan_pub))
    tag = sha3(STEALTH_TAG + shared + eph_pub)
    return eph_pub, tag


def recover_stealth_tag(recipient: StealthKeypair, ephemeral_pub: bytes) -> bytes:
    shared = recipient.shared(ephemeral_pub)
    return sha3(STEALTH_TAG + shared + ephemeral_pub)


# ==================== Shielded notes ====================

def commit(amount: int, tag: bytes, salt: bytes) -> bytes:
    return sha3(NOTE_TAG + amount.to_bytes(8, "big") + tag + salt)


def nullifier_of(commitment: bytes, owner_secret: bytes) -> bytes:
    return sha3(NULL_TAG + commitment + owner_secret)


@dataclass
class Note:
    amount: int
    tag: bytes
    salt: bytes
    owner_secret: bytes

    def commitment(self) -> bytes:
        return commit(self.amount, self.tag, self.salt)

    def nullifier(self) -> bytes:
        return nullifier_of(self.commitment(), self.owner_secret)


@dataclass
class ShieldedPool:
    leaves: list[bytes]
    roots: set[bytes]
    nullifiers: set[bytes]

    @classmethod
    def create(cls) -> "ShieldedPool":
        pool = cls([], set(), set())
        pool.roots.add(merkle_root(pool.leaves))
        return pool

    def root(self) -> bytes:
        return merkle_root(self.leaves)

    def root_known(self, root: bytes) -> bool:
        return root in self.roots

    def deposit(self, note: Note) -> int:
        c = note.commitment()
        if c in self.leaves:
            raise ValueError("duplicate note commitment")
        self.leaves.append(c)
        self.roots.add(self.root())
        return len(self.leaves) - 1

    def spend(self, note: Note, index: int, root: bytes, proof: list[tuple[bytes, bool]]) -> int:
        c = note.commitment()
        if index < 0 or index >= len(self.leaves) or self.leaves[index] != c:
            raise ValueError("note not in pool")
        if not self.root_known(root):
            raise ValueError("unknown anchor root")
        if not verify_merkle_proof(c, proof, root):
            raise ValueError("bad merkle proof")
        nf = note.nullifier()
        if nf in self.nullifiers:
            raise ValueError("note already spent (nullifier seen)")
        self.nullifiers.add(nf)
        return note.amount

    def proof_for(self, index: int) -> list[tuple[bytes, bool]]:
        return merkle_proof(self.leaves, index)
