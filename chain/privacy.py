"""
AegisChain — приватные платежи: stealth-адреса и shielded-пул.

Stealth: одноразовый выход из гибридного PQ-KEM (X25519 + ML-KEM-768) между
отправителем и scan-ключом получателя → выход не линкуется с адресом, устойчив
к квантовому взлому (оба компонента обязательны, анти-downgrade).

Shielded: суммы и владение скрыты за коммитментами в Merkle-дереве; при трате
раскрывается нота + путь Меркла и публикуется nullifier (против двойной траты).
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from chain import pq_kem
from chain.hashing import merkle_proof, merkle_root, sha3, verify_merkle_proof

NOTE_TAG = b"AEGIS-NOTE-v1"
NULL_TAG = b"AEGIS-NULL-v1"
STEALTH_TAG = b"AEGIS-STEALTH-v1"


# ==================== Stealth (гибрид PQ) ====================

@dataclass
class StealthKeypair:
    priv: pq_kem.HybridPrivateKey

    @classmethod
    def generate(cls) -> "StealthKeypair":
        return cls(pq_kem.HybridPrivateKey.generate())

    @property
    def pub(self) -> pq_kem.HybridPublicKey:
        return self.priv.public()

    def scan_public(self) -> str:
        return self.pub.to_bytes().hex()

    def secret(self) -> bytes:
        """Секрет владельца = оба приватных компонента."""
        return sha3(b"AEGIS-OWNER-v1" + self.priv.x_priv.private_bytes_raw() + self.priv.dk)


def make_stealth_output(recipient_scan_pub: pq_kem.HybridPublicKey) -> tuple[bytes, bytes]:
    """Отправитель создаёт одноразовый выход: (enc-байты, тег)."""
    enc, shared = pq_kem.encapsulate(recipient_scan_pub)
    tag = sha3(STEALTH_TAG + shared + enc.to_bytes())
    return enc.to_bytes(), tag


def recover_stealth_tag(recipient: StealthKeypair, enc_bytes: bytes) -> bytes:
    enc = pq_kem.Encapsulation.from_bytes(enc_bytes)
    shared = pq_kem.decapsulate(recipient.priv, enc)
    return sha3(STEALTH_TAG + shared + enc_bytes)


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
