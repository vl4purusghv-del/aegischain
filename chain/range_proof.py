"""
AegisChain — конфиденциальные суммы: Pedersen-коммитменты + Borromean range proof.

Доказательство в нулевое знание, что сумма в [0, 2^64), раскрывая только
commitment. Схема:
  • C_i = b_i·G + r_i·H  — коммитмент к каждому биту;
  • Borromean ring signature по паре (C_i, C_i − G) доказывает, что b_i ∈ {0,1};
  • C = ΣC_i связывается с суммой; значение остаётся скрытым.

Группа — secp256k1 (чистый Python). Схема не интерактивна (Fiat–Shamir).
НЕ range-proof «на доверии»: без знания r_i подделать нельзя.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

# ==================== secp256k1 ====================

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
BITS = 64

Point = tuple[int, int] | None


def _inv(a: int) -> int:
    return pow(a, P - 2, P)


def _add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    x1, y1 = a
    x2, y2 = b
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if a == b:
        lam = (3 * x1 * x1) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _mul(k: int, pt: Point) -> Point:
    """Умножение через Jacobian (одна инверсия на всё)."""
    k %= N
    if k == 0 or pt is None:
        return None
    x, y = pt
    X, Y, Z = 0, 1, 0  # точка на бесконечности
    for bit in bin(k)[2:]:
        X, Y, Z = _jdouble(X, Y, Z)
        if bit == "1":
            X, Y, Z = _jadd_mixed(X, Y, Z, x, y)
    if Z == 0:
        return None
    zi = _inv(Z)
    zi2 = zi * zi % P
    return (X * zi2 % P, Y * zi2 % P * zi % P)


def _jdouble(X, Y, Z):
    if Y == 0 or Z == 0:
        return (0, 1, 0)
    S = 4 * X * Y % P * Y % P
    M = 3 * X * X % P
    Xn = (M * M - 2 * S) % P
    Yn = (M * (S - Xn) - 8 * Y**4) % P
    Zn = 2 * Y * Z % P
    return (Xn, Yn, Zn)


def _jadd_mixed(X1, Y1, Z1, x2, y2):
    if Z1 == 0:
        return (x2, y2, 1)
    Z1Z1 = Z1 * Z1 % P
    U2 = x2 * Z1Z1 % P
    S2 = y2 * Z1 % P * Z1Z1 % P
    H = (U2 - X1) % P
    R = (S2 - Y1) % P
    if H == 0:
        if R == 0:
            return _jdouble(X1, Y1, Z1)
        return (0, 1, 0)
    HH = H * H % P
    HHH = H * HH % P
    V = X1 * HH % P
    Xn = (R * R - HHH - 2 * V) % P
    Yn = (R * (V - Xn) - Y1 * HHH) % P
    Zn = Z1 * H % P
    return (Xn, Yn, Zn)


def _serialize(pt: Point) -> bytes:
    if pt is None:
        return b"\x00"
    prefix = b"\x02" if pt[1] % 2 == 0 else b"\x03"
    return prefix + pt[0].to_bytes(32, "big")


def _hash_to_point(seed: bytes) -> Point:
    counter = 0
    while True:
        h = hashlib.sha3_256(seed + counter.to_bytes(4, "big")).digest()
        x = int.from_bytes(h, "big") % P
        rhs = (pow(x, 3, P) + 7) % P
        y = pow(rhs, (P + 1) // 4, P)
        if pow(y, 2, P) == rhs:
            return (x, y if y % 2 == 0 else P - y)
        counter += 1


# Нью-совместимая образующая H (никто не знает log_G(H))
H = _hash_to_point(b"AEGIS-PEDERSEN-H-v1")


def commit(value: int, blinding: int) -> Point:
    return _add(_mul(value, G), _mul(blinding, H))


def _h(*parts: bytes) -> bytes:
    ctx = hashlib.sha3_256()
    for p in parts:
        ctx.update(p)
    return ctx.digest()


def _scalar(b: bytes) -> int:
    return int.from_bytes(b, "big") % N


def _challenge(e_bytes: bytes, msg: bytes, ring: int, eidx: int) -> int:
    return _scalar(_h(e_bytes, msg, ring.to_bytes(4, "big"), eidx.to_bytes(4, "big")))


@dataclass
class RangeProof:
    c_points: list[bytes]
    c_sum: bytes
    proof: list[tuple[int, int]]     # s[ring][branch]
    e0: bytes
    blinding: int = 0


def prove(value: int, blinding: int | None = None) -> RangeProof:
    if value < 0 or value >= 2**BITS:
        raise ValueError("value out of 64-bit range")

    c_points: list[Point] = []
    blinds: list[int] = []
    rights: list[int] = []
    s: list[list[int]] = [[0, 0] for _ in range(BITS)]
    total_r = 0

    for i in range(BITS):
        b = (value >> i) & 1
        r = _scalar(secrets.token_bytes(32)) if i < BITS - 1 else None
        if i < BITS - 1:
            total_r = (total_r + r) % N
            blinds.append(r)
        else:
            r = (blinding - total_r) % N if blinding is not None else _scalar(secrets.token_bytes(32))
            total_r = (total_r + r) % N
            blinds.append(r)
        c_points.append(commit(b << i, r))
        rights.append(_scalar(secrets.token_bytes(32)))
        s[i][0] = _scalar(secrets.token_bytes(32))
        s[i][1] = _scalar(secrets.token_bytes(32))

    C: Point = None
    for p in c_points:
        C = _add(C, p)
    c_sum = _serialize(C)
    msg = c_sum + b"".join(_serialize(p) for p in c_points)

    # 1-й проход: от секретной точки вперёд до конца ринга
    closing: list[bytes] = []
    for i in range(BITS):
        b = (value >> i) & 1
        P0 = c_points[i]
        P1 = _add(P0, _mul((-(1 << i)) % N, G))
        pts = [P0, P1]
        tmp = _serialize(_mul(rights[i], H))
        for j in range(b + 1, 2):
            e = _challenge(tmp, msg, i, j)
            s[i][j] = _scalar(secrets.token_bytes(32))
            r = _add(_mul(e, pts[j]), _mul(s[i][j], H))
            tmp = _serialize(r)
        closing.append(tmp)

    e0 = _h(b"".join(closing), msg)

    # 2-й проход: от начала ринга до секретной точки, затем решение
    for i in range(BITS):
        b = (value >> i) & 1
        P0 = c_points[i]
        P1 = _add(P0, _mul((-(1 << i)) % N, G))
        pts = [P0, P1]
        e = _challenge(e0, msg, i, 0)
        for j in range(0, b):
            r = _add(_mul(e, pts[j]), _mul(s[i][j], H))
            e = _challenge(_serialize(r), msg, i, j + 1)
        s[i][b] = (rights[i] - e * blinds[i]) % N

    return RangeProof(c_points=[_serialize(p) for p in c_points],
                      c_sum=c_sum, proof=[(s1, s2) for s1, s2 in s],
                      e0=e0, blinding=total_r)


def _deser(b: bytes) -> Point:
    if b == b"\x00":
        return None
    return (int.from_bytes(b[1:], "big"), None)  # y не нужен как есть — восстановим


def _deserialize(b: bytes) -> Point:
    if b == b"\x00" or len(b) != 33:
        return None
    x = int.from_bytes(b[1:], "big")
    rhs = (pow(x, 3, P) + 7) % P
    y = pow(rhs, (P + 1) // 4, P)
    if pow(y, 2, P) != rhs:
        return None
    if (y % 2 == 0) != (b[0] == 2):
        y = P - y
    return (x, y)


def verify(proof: RangeProof) -> bool:
    try:
        csum = _deserialize(proof.c_sum)
        cps = [_deserialize(b) for b in proof.c_points]
    except Exception:
        return False
    if csum is None or any(p is None for p in cps) or len(cps) != BITS:
        return False
    acc: Point = None
    for p in cps:
        acc = _add(acc, p)
    if acc != csum:
        return False

    msg = proof.c_sum + b"".join(proof.c_points)
    closing: list[bytes] = []
    for i in range(BITS):
        P0 = cps[i]
        P1 = _add(P0, _mul((-(1 << i)) % N, G))
        pts = [P0, P1]
        s0, s1 = proof.proof[i]
        e = _challenge(proof.e0, msg, i, 0)
        r0 = _add(_mul(e, pts[0]), _mul(s0, H))
        e = _challenge(_serialize(r0), msg, i, 1)
        r1 = _add(_mul(e, pts[1]), _mul(s1, H))
        closing.append(_serialize(r1))

    e0p = _h(b"".join(closing), msg)
    return e0p == proof.e0


# ==================== сериализация ====================

def proof_to_dict(proof: RangeProof) -> dict:
    return {
        "c_points": [b.hex() for b in proof.c_points],
        "c_sum": proof.c_sum.hex(),
        "proof": [[a, b] for a, b in proof.proof],
        "e0": proof.e0.hex(),
    }


def proof_from_dict(d: dict) -> RangeProof:
    return RangeProof(
        c_points=[bytes.fromhex(x) for x in d["c_points"]],
        c_sum=bytes.fromhex(d["c_sum"]),
        proof=[(int(a), int(b)) for a, b in d["proof"]],
        e0=bytes.fromhex(d["e0"]),
    )
