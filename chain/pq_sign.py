"""
AegisChain — пост-квантовые подписи: WOTS+ (Winternitz) над SHA3 + Merkle (MSS).

Почему это «перешагивает» Lamport:
  • подпись ~2 КБ вместо ~24 КБ (в 11 раз компактнее) → дешевле и быстрее;
  • Winternitz-цепочки + контрольная сумма — та же hash-based стойкость к
    квантовому компьютеру (алгоритм Шора бесполезен против хешей);
  • параметризованная высота дерева → сотни/тысячи подписей на ключ с ротацией.

Стойкость опирается ТОЛЬКО на SHA3-256. Каждый лист — одноразовая подпись WOTS+.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from chain.hashing import merkle_proof, merkle_root, sha3, verify_merkle_proof

N = 32                 # размер элемента (256 бит)
W = 16                 # основание Winternitz (4 бита)
MAX_CHAIN = W - 1      # 15
LEN1 = 64              # 256 / 4
LEN2 = 3               # контрольная сумма
LEN = LEN1 + LEN2      # 67 цепочек
HEIGHT = 4
CHAIN_TAG = b"wots-chain"
LEAF_TAG = b"wots-leaf"


def _f(x: bytes) -> bytes:
    return sha3(CHAIN_TAG + x)


def _digits(msg: bytes) -> list[int]:
    assert len(msg) == N
    digs: list[int] = []
    for byte in msg:
        digs.append(byte >> 4)
        digs.append(byte & 0x0F)
    checksum = sum(MAX_CHAIN - d for d in digs)
    for shift in (8, 4, 0):
        digs.append((checksum >> shift) & 0x0F)
    return digs


def _chain(x: bytes, steps: int) -> bytes:
    for _ in range(steps):
        x = _f(x)
    return x


@dataclass
class WOTSKeypair:
    chains: list[bytes]  # приватные стартовые значения (LEN штук)

    @classmethod
    def generate(cls) -> "WOTSKeypair":
        return cls([os.urandom(N) for _ in range(LEN)])

    def pub(self) -> list[bytes]:
        return [_chain(c, MAX_CHAIN) for c in self.chains]

    def leaf(self) -> bytes:
        h = sha3(LEAF_TAG)
        for p in self.pub():
            h = sha3(h + p)
        return h


# обратная совместимость
LamportKeypair = WOTSKeypair


def lamport_sign(digest: bytes, kp: WOTSKeypair) -> bytes:
    digs = _digits(digest)
    return b"".join(_chain(kp.chains[i], digs[i]) for i in range(LEN))


def lamport_verify(digest: bytes, sig: bytes, pub: list[bytes]) -> bool:
    if len(sig) != LEN * N or len(pub) != LEN:
        return False
    digs = _digits(digest)
    for i in range(LEN):
        start = i * N
        recovered = _chain(sig[start:start + N], MAX_CHAIN - digs[i])
        if recovered != pub[i]:
            return False
    return True


def _pub_from_signature(digest: bytes, sig: bytes) -> list[bytes]:
    digs = _digits(digest)
    out = []
    for i in range(LEN):
        start = i * N
        out.append(_chain(sig[start:start + N], MAX_CHAIN - digs[i]))
    return out


def _leaf_from_pub(pub: list[bytes]) -> bytes:
    h = sha3(LEAF_TAG)
    for p in pub:
        h = sha3(h + p)
    return h


# ==================== MSS ====================

@dataclass
class MSSPrivateKey:
    keypairs: list[WOTSKeypair]
    leaves: list[bytes]
    root: bytes
    next_index: int = 0

    @classmethod
    def generate(cls, height: int = HEIGHT) -> "MSSPrivateKey":
        kps = [WOTSKeypair.generate() for _ in range(1 << height)]
        leaves = [kp.leaf() for kp in kps]
        return cls(kps, leaves, merkle_root(leaves), 0)

    def exhausted(self) -> bool:
        return self.next_index >= len(self.keypairs)


@dataclass
class MSSSignature:
    digest: bytes
    index: int
    sig: bytes
    pub: list[bytes]
    auth_path: list[tuple[bytes, bool]]

    def to_bytes(self) -> bytes:
        parts = [struct.pack(">I", self.index), self.digest,
                 struct.pack(">I", len(self.sig)), self.sig]
        parts.append(struct.pack(">I", len(self.pub)))
        for p in self.pub:
            parts.append(p)
        parts.append(struct.pack(">I", len(self.auth_path)))
        for sib, is_left in self.auth_path:
            parts.append(b"\x01" if is_left else b"\x00")
            parts.append(sib)
        return b"".join(parts)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "MSSSignature":
        pos = 0
        index = struct.unpack(">I", raw[pos:pos + 4])[0]; pos += 4
        digest = raw[pos:pos + N]; pos += N
        slen = struct.unpack(">I", raw[pos:pos + 4])[0]; pos += 4
        sig = raw[pos:pos + slen]; pos += slen
        n = struct.unpack(">I", raw[pos:pos + 4])[0]; pos += 4
        pub = [raw[pos + i * N:pos + (i + 1) * N] for i in range(n)]; pos += n * N
        plen = struct.unpack(">I", raw[pos:pos + 4])[0]; pos += 4
        path = []
        for _ in range(plen):
            is_left = raw[pos:pos + 1] == b"\x01"; pos += 1
            sib = raw[pos:pos + N]; pos += N
            path.append((sib, is_left))
        return cls(digest, index, sig, pub, path)


def mss_sign(digest: bytes, priv: MSSPrivateKey) -> MSSSignature:
    if priv.exhausted():
        raise ValueError("MSS key exhausted — rotate key")
    idx = priv.next_index
    kp = priv.keypairs[idx]
    priv.next_index += 1
    return MSSSignature(digest, idx, lamport_sign(digest, kp), kp.pub(), merkle_proof(priv.leaves, idx))


def mss_verify(digest: bytes, sig: MSSSignature, root: bytes) -> bool:
    if sig.digest != digest or len(sig.pub) != LEN:
        return False
    if not lamport_verify(digest, sig.sig, sig.pub):
        return False
    return verify_merkle_proof(_leaf_from_pub(sig.pub), sig.auth_path, root)
