"""
AegisChain — хеширование и деревья Меркла.
Всё на SHA3-256 (пост-квантово устойчивый примитив).
"""

from __future__ import annotations

import hashlib


def sha3(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def hash_hex(*parts: bytes) -> str:
    h = hashlib.sha3_256()
    for p in parts:
        h.update(p)
    return h.hexdigest()


def double_sha3(data: bytes) -> bytes:
    return sha3(sha3(data))


def merkle_root(leaves: list[bytes]) -> bytes:
    """Корень дерева Меркла. Пустой список → 32 нулевых байт."""
    if not leaves:
        return b"\x00" * 32
    layer = list(leaves)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [sha3(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[tuple[bytes, bool]]:
    """
    Возвращает путь Меркла для листа index.
    Каждый элемент: (sibling_hash, is_left) где is_left=True значит сосед слева.
    """
    if index < 0 or index >= len(leaves):
        raise IndexError("leaf index out of range")
    proof: list[tuple[bytes, bool]] = []
    layer = list(leaves)
    idx = index
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        sibling = layer[idx ^ 1]
        proof.append((sibling, idx % 2 == 1))
        layer = [sha3(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
        idx //= 2
    return proof


def verify_merkle_proof(leaf: bytes, proof: list[tuple[bytes, bool]], root: bytes) -> bool:
    h = leaf
    for sibling, is_left in proof:
        h = sha3(sibling + h) if is_left else sha3(h + sibling)
    return h == root
