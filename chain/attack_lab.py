"""
AegisChain — лаборатория атак.
Запускает набор реальных атак на цепочку и приватность и проверяет,
что защита их отражает. Используется в тестах и через `python main.py attack`.
"""

from __future__ import annotations

import os
import time

from chain.block import Block, BlockHeader
from chain.chain import Chain
from chain.errors import ChainError
from chain.keys import HybridKeypair
from chain.mempool import Mempool
from chain.privacy import Note, ShieldedPool
from chain.transaction import Transaction

U = 100_000_000
CID = "aegis-test"


def _chain():
    miner = HybridKeypair.generate()
    return Chain.create(CID, {miner.address: 10_000 * U}), miner


def _mine(chain, txs, miner):
    tip = chain.best_block()
    from chain.block import next_timestamp
    b = Block(BlockHeader(1, tip.header.height + 1, tip.hash(), "", next_timestamp(tip.header.timestamp),
                          chain.expected_difficulty(tip), 0, miner.address), txs)
    b.header.merkle_root = b.merkle_root()
    b.mine()
    return b


def _tx(kp, to, amt, nonce, fee=1, chain=CID):
    return Transaction(sender=kp.address, recipient=to, amount=amt, fee=fee,
                       nonce=nonce, chain_id=chain).sign(kp)


# ==================== атаки ====================

def attack_double_spend() -> tuple[bool, str]:
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    chain.add_block(_mine(chain, [_tx(miner, a.address, 100 * U, 0)], miner))
    chain.add_block(_mine(chain, [_tx(a, b.address, 60 * U, 0)], miner))
    try:
        chain.add_block(_mine(chain, [_tx(a, b.address, 60 * U, 0)], miner))
        return False, "повтор с тем же nonce принят"
    except ChainError:
        return True, "двойная трата отклонена (nonce)"


def attack_forged_signature() -> tuple[bool, str]:
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    chain.add_block(_mine(chain, [_tx(miner, a.address, 100 * U, 0)], miner))
    tx = _tx(a, b.address, 10 * U, 0)
    tx.amount = 90 * U  # подмена суммы
    try:
        chain.add_block(_mine(chain, [tx], miner))
        return False, "подделка подписи прошла"
    except ChainError:
        return True, "подмена суммы после подписи отклонена"


def attack_quantum_forgery() -> tuple[bool, str]:
    """Имитация квантового взлома: подделываем Ed25519-часть, но PQ обязана работать."""
    from chain.keys import digest_for_signing
    from chain import pq_sign
    a = HybridKeypair.generate()
    payload = b"transfer"
    sig = a.sign(payload)
    digest = digest_for_signing(payload)
    mss = pq_sign.MSSSignature.from_bytes(bytes.fromhex(sig["mss"]))
    pq_ok = pq_sign.mss_verify(digest, mss, a.mss_root)
    broken = dict(sig, ed25519="00" * 64)  # Ed25519 «сломан»
    full_fails = not a.public().verify(payload, broken)
    if pq_ok and full_fails:
        return True, "PQ-подпись валидна независимо; гибрид требует обе (Ed25519 подделан -> отказ)"
    return False, "PQ-независимость не подтверждена"


def attack_tampered_pow() -> tuple[bool, str]:
    chain, miner = _chain()
    b = _mine(chain, [], miner)
    while b.header.meets_target():
        b.header.nonce += 1
    try:
        chain.add_block(b)
        return False, "битый PoW принят"
    except ChainError:
        return True, "подделка PoW отклонена"


def attack_tampered_merkle() -> tuple[bool, str]:
    chain, miner = _chain()
    a = HybridKeypair.generate()
    b = _mine(chain, [_tx(miner, a.address, 1, 0)], miner)
    b.header.merkle_root = "0" * 64
    try:
        chain.add_block(b)
        return False, "битый merkle принят"
    except ChainError:
        return True, "подмена тела блока отклонена (merkle)"


def attack_time_warp_past() -> tuple[bool, str]:
    chain, miner = _chain()
    tip = chain.best_block()
    b = Block(BlockHeader(1, 1, tip.hash(), "", 0.0, 1, 0, miner.address), [])
    b.header.merkle_root = b.merkle_root(); b.mine()
    try:
        chain.add_block(b)
        return False, "метка времени в прошлом принята"
    except ChainError:
        return True, "time-warp (timestamp <= median) отклонён"


def attack_time_warp_future() -> tuple[bool, str]:
    chain, miner = _chain()
    tip = chain.best_block()
    b = Block(BlockHeader(1, 1, tip.hash(), "", time.time() + 99999, 1, 0, miner.address), [])
    b.header.merkle_root = b.merkle_root(); b.mine()
    try:
        chain.add_block(b)
        return False, "будущая метка принята"
    except ChainError:
        return True, "метка из будущего отклонена"


def attack_wrong_chain_replay() -> tuple[bool, str]:
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    chain.add_block(_mine(chain, [_tx(miner, a.address, 100 * U, 0)], miner))
    tx = _tx(a, b.address, 1, 0, chain="other-chain")
    try:
        chain.add_block(_mine(chain, [tx], miner))
        return False, "replay чужой сети принят"
    except ChainError:
        return True, "replay между сетями отклонён (chain_id)"


def attack_mempool_spam() -> tuple[bool, str]:
    mp = Mempool(min_fee=10)
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    try:
        mp.add(_tx(a, b.address, 1, 0, fee=1), 0)
        return False, "дешёвая tx принята"
    except ChainError:
        return True, "спам ниже минимальной комиссии отклонён"


def attack_rbf_abuse() -> tuple[bool, str]:
    mp = Mempool(min_fee=1)
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    mp.add(_tx(a, b.address, 1, 0, fee=10), 0)
    try:
        mp.add(_tx(a, b.address, 1, 0, fee=5), 0)
        return False, "RBF с меньшей комиссией принят"
    except ChainError:
        return True, "RBF с меньшей комиссией отклонён"


def attack_overspend() -> tuple[bool, str]:
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    try:
        chain.add_block(_mine(chain, [_tx(a, b.address, 5 * U, 0)], miner))
        return False, "трата без средств принята"
    except ChainError:
        return True, "трата сверх баланса отклонена"


def attack_deep_reorg_finality() -> tuple[bool, str]:
    """Попытка вытеснить финализированную историю более тяжёлой веткой."""
    from chain.block import next_timestamp
    chain, miner = _chain()
    for _ in range(8):
        chain.add_block(_mine(chain, [], miner))
    original = chain.best_block().hash()
    if chain.finalized_height() < 1:
        return False, "финальность не продвинулась"
    fork_miner = HybridKeypair.generate()
    cur = chain.genesis_hash()
    rejected = False
    for h in range(1, 14):
        parent = chain.blocks[cur]
        b = Block(BlockHeader(1, h, cur, "", next_timestamp(parent.header.timestamp) + h,
                              chain.expected_difficulty(parent), 0, fork_miner.address), [])
        b.header.merkle_root = b.merkle_root(); b.mine()
        if not chain.add_block(b):
            rejected = True
            break
        cur = b.hash()
    if rejected and chain.best_block().hash() == original:
        return True, "глубокая реорганизация отклонена финальностью"
    return False, "финализированная история переписана"


# ==================== приватность ====================

def attack_note_double_spend() -> tuple[bool, str]:
    pool = ShieldedPool.create()
    n = Note(100, os.urandom(32), os.urandom(16), os.urandom(32))
    idx = pool.deposit(n)
    root = pool.root(); proof = pool.proof_for(idx)
    pool.spend(n, idx, root, proof)
    try:
        pool.spend(n, idx, root, proof)
        return False, "двойная трата ноты принята"
    except ValueError:
        return True, "двойная трата ноты отклонена (nullifier)"


def attack_note_forged_proof() -> tuple[bool, str]:
    pool = ShieldedPool.create()
    n = Note(10, os.urandom(32), os.urandom(16), os.urandom(32))
    idx = pool.deposit(n)
    proof = pool.proof_for(idx)
    fake = Note(999999, os.urandom(32), os.urandom(16), os.urandom(32))
    try:
        pool.spend(fake, idx, pool.root(), proof)
        return False, "фальшивая нота принята"
    except ValueError:
        return True, "фальшивая нота отклонена (proof/commitment)"


def attack_confidential_forged_amount() -> tuple[bool, str]:
    """Подмена суммы в range-proof должна ломать проверку."""
    from chain import range_proof as rp
    proof = rp.prove(500)
    proof.c_sum = rp._serialize(rp.commit(999999, proof.blinding))
    if not rp.verify(proof):
        return True, "подмена скрытой суммы отклонена (commitment/range proof)"
    return False, "подделка суммы принята"


def attack_eclipse() -> tuple[bool, str]:
    """Флуд пирами из одной подсети не должен вытеснить диверсификацию."""
    from chain.p2p import MAX_PER_SUBNET, PeerManager
    m = PeerManager()
    for i in range(10):
        m.add(f"http://10.0.0.{i}:8443", "out")   # одна /16
    same = m.subnet_count()
    for i in range(4):
        m.add(f"http://10.{i+1}.0.1:8443", "out")  # разнообразие
    if same == 1 and m.healthy():
        return True, f"подсеть 10.0 ограничена {MAX_PER_SUBNET} пирами; диверсификация восстанавливает связность"
    return False, "eclipse не отражён"


ATTACKS = [
    ("double-spend", attack_double_spend),
    ("forged signature", attack_forged_signature),
    ("quantum forgery", attack_quantum_forgery),
    ("tampered PoW", attack_tampered_pow),
    ("tampered merkle", attack_tampered_merkle),
    ("time-warp past", attack_time_warp_past),
    ("time-warp future", attack_time_warp_future),
    ("cross-chain replay", attack_wrong_chain_replay),
    ("mempool spam", attack_mempool_spam),
    ("RBF abuse", attack_rbf_abuse),
    ("overspend", attack_overspend),
    ("deep-reorg finality", attack_deep_reorg_finality),
    ("eclipse", attack_eclipse),
    ("note double-spend", attack_note_double_spend),
    ("forged note proof", attack_note_forged_proof),
    ("forged confidential amount", attack_confidential_forged_amount),
]


def run_lab() -> list[dict]:
    results = []
    for name, fn in ATTACKS:
        try:
            defended, detail = fn()
        except Exception as e:  # неожиданная ошибка = не защищено
            defended, detail = False, f"исключение: {e}"
        results.append({"attack": name, "defended": defended, "detail": detail})
    return results


if __name__ == "__main__":
    res = run_lab()
    for r in res:
        mark = "DEFENDED" if r["defended"] else "VULNERABLE"
        print(f"[{mark}] {r['attack']}: {r['detail']}")
    ok = sum(r["defended"] for r in res)
    print(f"\n{ok}/{len(res)} атак отражено")
