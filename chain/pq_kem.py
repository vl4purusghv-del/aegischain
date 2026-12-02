"""
AegisChain — гибридный пост-квантовый KEM (X25519 + ML-KEM-768).

Шары секрета: `shared = SHA3(x25519_ss || mlkem_ss || x_eph_pub || mlkem_ct)`.
Требуются ОБА компонента; отсутствие ML-KEM-компонента = ошибка (анти-downgrade).

ML-KEM — FIPS 203 (библиотека kyber-py 1.2.0, чистый Python, devnet-уровень).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from kyber_py.ml_kem import ML_KEM_768

from chain.hashing import sha3

KEM_TAG = b"AEGIS-HYBRID-KEM-v1"
CT_LEN = 32 + 1088  # x_eph(32) + длина ct ML-KEM-768; фактическую пишем в заголовке


class DowngradeError(Exception):
    pass


def _kdf(x_ss: bytes, pq_ss: bytes, x_pub: bytes, ct: bytes) -> bytes:
    return sha3(KEM_TAG + x_ss + pq_ss + x_pub + ct)


@dataclass
class HybridPublicKey:
    x_pub: bytes
    ek: bytes

    def to_bytes(self) -> bytes:
        return struct.pack(">H", len(self.ek)) + self.ek + self.x_pub

    @classmethod
    def from_bytes(cls, raw: bytes) -> "HybridPublicKey":
        n = struct.unpack(">H", raw[:2])[0]
        ek = raw[2:2 + n]
        x_pub = raw[2 + n:]
        if len(x_pub) != 32 or len(ek) == 0:
            raise ValueError("bad public key")
        return cls(x_pub, ek)


@dataclass
class HybridPrivateKey:
    x_priv: X25519PrivateKey
    dk: bytes
    ek: bytes

    def public(self) -> HybridPublicKey:
        x_pub = self.x_priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return HybridPublicKey(x_pub, self.ek)

    @classmethod
    def generate(cls) -> "HybridPrivateKey":
        x_priv = X25519PrivateKey.generate()
        ek, dk = ML_KEM_768.keygen()
        return cls(x_priv, dk, ek)


@dataclass
class Encapsulation:
    x_eph: bytes
    ct: bytes

    def to_bytes(self) -> bytes:
        return struct.pack(">I", len(self.ct)) + self.ct + self.x_eph

    @classmethod
    def from_bytes(cls, raw: bytes) -> "Encapsulation":
        n = struct.unpack(">I", raw[:4])[0]
        ct = raw[4:4 + n]
        x_eph = raw[4 + n:]
        if len(x_eph) != 32:
            raise ValueError("bad encapsulation")
        return cls(x_eph, ct)


def encapsulate(pub: HybridPublicKey) -> tuple[Encapsulation, bytes]:
    x_eph = X25519PrivateKey.generate()
    x_eph_pub = x_eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    x_ss = x_eph.exchange(X25519PublicKey.from_public_bytes(pub.x_pub))
    pq_ss, ct = ML_KEM_768.encaps(pub.ek)
    shared = _kdf(x_ss, pq_ss, x_eph_pub, ct)
    return Encapsulation(x_eph_pub, ct), shared


def decapsulate(priv: HybridPrivateKey, enc: Encapsulation) -> bytes:
    if not enc.ct:
        raise DowngradeError("missing ML-KEM ciphertext")
    x_ss = priv.x_priv.exchange(X25519PublicKey.from_public_bytes(enc.x_eph))
    pq_ss = ML_KEM_768.decaps(priv.dk, enc.ct)
    return _kdf(x_ss, pq_ss, enc.x_eph, enc.ct)
