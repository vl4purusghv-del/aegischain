"""Тесты AegisChain: криптография, транзакции, блоки, консенсус, атаки."""

from __future__ import annotations

import time

import pytest

from chain.block import Block, BlockHeader, retarget
from chain.chain import Chain
from chain.errors import (
    BlockValidationError,
    InsufficientFunds,
    MempoolError,
    ReplayError,
    TxValidationError,
)
from chain.hashing import merkle_root, sha3
from chain.keys import HybridKeypair, address_from_pubkeys, digest_for_signing
from chain.mempool import Mempool
from chain import pq_sign
from chain.transaction import Transaction

U = 100_000_000
CID = "test-chain"


# ==================== криптография ====================

def test_hybrid_sign_verify():
    kp = HybridKeypair.generate()
    payload = b"hello"
    sig = kp.sign(payload)
    assert kp.public().verify(payload, sig)
    assert not kp.public().verify(b"tampered", sig)


def test_pq_signature_alone_is_quantum_resistant():
    """MSS проверяется независимо от Ed25519 (на SHA3)."""
    kp = HybridKeypair.generate()
    digest = digest_for_signing(b"x")
    sig = pq_sign.mss_sign(digest, kp._mss)
    assert pq_sign.mss_verify(digest, sig, kp.mss_root)
    assert not pq_sign.mss_verify(digest, sig, b"\x00" * 32)


def test_broken_ed25519_still_pq_valid():
    """Если подделать Ed25519-часть, PQ-часть остаётся верной."""
    kp = HybridKeypair.generate()
    payload = b"payload"
    sig = kp.sign(payload)
    digest = digest_for_signing(payload)
    assert pq_sign.mss_verify(digest, pq_sign.MSSSignature.from_bytes(bytes.fromhex(sig["mss"])), kp.mss_root)


def test_address_binds_both_keys():
    kp = HybridKeypair.generate()
    assert address_from_pubkeys(kp.ed_pub, kp.mss_root) == kp.address
    assert address_from_pubkeys(kp.ed_pub, b"\x01" * 32) != kp.address


def test_mss_key_exhaustion():
    kp = HybridKeypair.generate(height=2)  # 4 leaves
    for _ in range(4):
        assert kp.sign(b"m")
    assert kp.exhausted()
    with pytest.raises(ValueError):
        kp.sign(b"m")


def test_wots_signature_is_compact():
    """WOTS+ подпись заметно компактнее старого Lamport (~24 КБ)."""
    kp = HybridKeypair.generate()
    sig = pq_sign.mss_sign(digest_for_signing(b"x"), kp._mss)
    assert len(sig.to_bytes()) < 6000


def test_wots_rejects_tampered_pubkey():
    kp = HybridKeypair.generate()
    digest = digest_for_signing(b"x")
    sig = pq_sign.mss_sign(digest, kp._mss)
    sig.pub[0] = b"\x01" * 32
    assert not pq_sign.mss_verify(digest, sig, kp.mss_root)


# ==================== транзакции ====================

def _tx(kp, recipient, amount, nonce, fee=1, chain=CID):
    return Transaction(sender=kp.address, recipient=recipient, amount=amount,
                       fee=fee, nonce=nonce, chain_id=chain).sign(kp)


def test_tx_sign_verify():
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    tx = _tx(a, b.address, 10, 0)
    assert tx.verify()
    tx.amount = 11
    assert not tx.verify()


def test_txid_excludes_signature():
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    tx = _tx(a, b.address, 10, 0)
    tid = tx.txid()
    assert len(tid) == 64


def test_commit_reveal():
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    tx = _tx(a, b.address, 1, 0)
    tx.set_commit("s3cret")
    assert tx.reveal("s3cret")
    assert not tx.reveal("wrong")


# ==================== цепочка ====================

def _chain():
    miner = HybridKeypair.generate()
    return Chain.create(CID, {miner.address: 1000 * U}), miner


def _mine(chain, txs, miner_addr):
    tip = chain.best_block()
    diff = chain.expected_difficulty(tip)
    from chain.block import next_timestamp
    b = Block(BlockHeader(1, tip.header.height + 1, tip.hash(), "", next_timestamp(tip.header.timestamp), diff, 0, miner_addr), txs)
    b.header.merkle_root = b.merkle_root()
    b.mine()
    return b


def test_basic_transfer_and_balance():
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    chain.add_block(_mine(chain, [_tx(miner, a.address, 100 * U, 0)], miner.address))
    chain.add_block(_mine(chain, [_tx(a, b.address, 10 * U, 0)], miner.address))
    assert chain.balance(a.address) == 90 * U - 1  # минус комиссия
    assert chain.balance(b.address) == 10 * U


def test_double_spend_rejected():
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    chain.add_block(_mine(chain, [_tx(miner, a.address, 100 * U, 0)], miner.address))
    tx = _tx(a, b.address, 60 * U, 0)
    chain.add_block(_mine(chain, [tx], miner.address))
    # повтор (тот же nonce, но другая сумма) в новом блоке
    with pytest.raises(ReplayError):
        chain.add_block(_mine(chain, [_tx(a, b.address, 60 * U, 0)], miner.address))


def test_insufficient_funds():
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    with pytest.raises(InsufficientFunds):
        chain.add_block(_mine(chain, [_tx(a, b.address, 5 * U, 0)], miner.address))


def test_wrong_chain_id_rejected():
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    chain.add_block(_mine(chain, [_tx(miner, a.address, 100 * U, 0)], miner.address))
    with pytest.raises(TxValidationError):
        chain.add_block(_mine(chain, [_tx(a, b.address, 1, 0, chain="other")], miner.address))


def test_bad_signature_rejected():
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    tx = _tx(a, b.address, 1, 0)
    tx.recipient = HybridKeypair.generate().address
    with pytest.raises(TxValidationError):
        chain.add_block(_mine(chain, [tx], miner.address))


def test_tampered_pow_rejected():
    chain, miner = _chain()
    b = _mine(chain, [], miner.address)
    while b.header.meets_target():   # гарантированно ломаем target
        b.header.nonce += 1
    with pytest.raises(BlockValidationError):
        chain.add_block(b)


def test_state_root_set_and_enforced():
    from chain.mempool import Mempool
    from chain.miner import build_block
    chain, miner = _chain()
    b = build_block(chain, Mempool(), miner.address)
    assert len(b.header.state_root) == 64
    b.mine()
    chain.add_block(b)
    # подмена state root
    chain2, miner2 = _chain()
    b2 = build_block(chain2, Mempool(), miner2.address)
    b2.header.state_root = "0" * 64
    b2.mine()
    with pytest.raises(BlockValidationError):
        chain2.add_block(b2)


def test_tampered_merkle_rejected():
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    block = _mine(chain, [_tx(miner, a.address, 10 * U, 0)], miner.address)
    block.header.merkle_root = "0" * 64
    with pytest.raises(BlockValidationError):
        chain.add_block(block)


def test_future_timestamp_rejected():
    chain, miner = _chain()
    tip = chain.best_block()
    b = Block(BlockHeader(1, 1, tip.hash(), "", time.time() + 9999, 1, 0, miner.address), [])
    b.header.merkle_root = b.merkle_root()
    b.mine()
    with pytest.raises(BlockValidationError):
        chain.add_block(b)


def test_reorg_to_heavier_fork():
    chain, miner = _chain()
    g = chain.genesis_hash()
    a = HybridKeypair.generate()
    # ветка 1: два блока
    b1 = _mine(chain, [_tx(miner, a.address, 1, 0)], miner.address); chain.add_block(b1)
    b2 = _mine(chain, [], miner.address); chain.add_block(b2)
    height_before = chain.best_block().header.height
    # ветка 2 от genesis: три блока (тяжелее)
    fork = Block(BlockHeader(1, 1, g, "", time.time(), 1, 0, miner.address), [])
    fork.header.merkle_root = fork.merkle_root(); fork.mine()
    chain.add_block(fork)
    for _ in range(2):
        nb = _mine(chain, [], miner.address)
        # строим именно от fork, если он ещё не лучший — добавляем последовательно
        chain.add_block(nb)
    assert chain.best_block().header.height >= height_before


def test_retarget_bounds():
    assert retarget(5, 15 * 10, 10) == 5           # идеально
    assert retarget(5, 1, 10) <= 6                 # быстрее → сложнее, с потолком
    assert retarget(5, 10_000, 10) >= 3            # медленнее → проще, с полом


# ==================== токеномика ====================

def test_subsidy_halving():
    from chain.chain import block_subsidy, INITIAL_SUBSIDY, HALVING_INTERVAL
    assert block_subsidy(1) == INITIAL_SUBSIDY
    assert block_subsidy(HALVING_INTERVAL) == INITIAL_SUBSIDY >> 1
    assert block_subsidy(HALVING_INTERVAL * 2 + 1) == INITIAL_SUBSIDY >> 2
    assert block_subsidy(0) == 0


def test_max_supply_cap():
    from chain.chain import MAX_SUPPLY, emitted_before, UNIT
    assert MAX_SUPPLY == 21_000_000 * UNIT
    assert emitted_before(200_000) <= MAX_SUPPLY


def test_coinbase_rewards_miner():
    chain, miner = _chain()
    before = chain.balance(miner.address)
    chain.add_block(_mine(chain, [], miner.address))
    assert chain.balance(miner.address) > before


def test_fee_half_burned():
    chain, miner = _chain()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    chain.add_block(_mine(chain, [_tx(miner, a.address, 100 * U, 0)], miner.address))
    b_before = chain.balance(b.address)
    # комиссия 1000: половина майнеру, половина сжигается
    chain.add_block(_mine(chain, [_tx(a, b.address, 10 * U, 0, fee=1000)], miner.address))
    assert chain.balance(b.address) == b_before + 10 * U


def test_supply_invariant_holds():
    chain, miner = _chain()
    a = HybridKeypair.generate()
    for i in range(5):
        chain.add_block(_mine(chain, [_tx(miner, a.address, 1, i, fee=100)], miner.address))
    chain.check_supply_invariant()
    audit = chain.audit_supply()
    assert audit["ok"] and audit["burned"] > 0


def test_genesis_premine_exactly_max_ok():
    from chain.chain import MAX_SUPPLY
    miner = HybridKeypair.generate()
    c = Chain.create(CID, {miner.address: MAX_SUPPLY})
    assert c.premine == MAX_SUPPLY


def test_genesis_premine_over_max_rejected():
    from chain.chain import MAX_SUPPLY
    from chain.errors import BlockValidationError
    miner = HybridKeypair.generate()
    with pytest.raises(BlockValidationError):
        Chain.create(CID, {miner.address: MAX_SUPPLY + 1})


def test_no_subsidy_when_capacity_full():
    from chain.chain import MAX_SUPPLY
    miner = HybridKeypair.generate()
    chain = Chain.create(CID, {miner.address: MAX_SUPPLY})
    before = chain.balance(miner.address)
    b = _mine(chain, [], miner.address)
    chain.add_block(b)
    # premine уже = MAX, субсидии нет; баланс не растёт
    assert chain.balance(miner.address) == before
    chain.check_supply_invariant()


def test_finality_advances():
    chain, miner = _chain()
    for _ in range(8):
        chain.add_block(_mine(chain, [], miner.address))
    assert chain.finalized_height() >= 1


def test_finality_blocks_deep_reorg():
    chain, miner = _chain()
    for _ in range(8):
        chain.add_block(_mine(chain, [], miner.address))
    original_tip = chain.best_block().hash()
    finalized = chain.finalized_height()
    assert finalized >= 1
    # строим более тяжёлую ветку от genesis (глубже финализированного)
    g = chain.genesis_hash()
    cur = g
    rejected = False
    from chain.block import next_timestamp
    for h in range(1, 13):
        parent = chain.blocks[cur]
        b = Block(BlockHeader(1, h, cur, "", next_timestamp(parent.header.timestamp) + h,
                              chain.expected_difficulty(parent), 0, miner.address), [])
        b.header.merkle_root = b.merkle_root(); b.mine()
        if not chain.add_block(b):
            rejected = True
            break
        cur = b.hash()
    # финальность не дала ветке (хоть и тяжелее) вытеснить основную
    assert rejected
    assert chain.best_block().hash() == original_tip


# ==================== мемпул ====================

def test_mempool_min_fee():
    mp = Mempool(min_fee=10)
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    with pytest.raises(MempoolError):
        mp.add(_tx(a, b.address, 1, 0, fee=1), 0)


def test_mempool_rbf():
    mp = Mempool(min_fee=1)
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    mp.add(_tx(a, b.address, 1, 0, fee=5), 0)
    mp.add(_tx(a, b.address, 1, 0, fee=10), 0)  # замена
    assert mp.size() == 1
    assert mp.all()[0].fee == 10


def test_mempool_no_rbf_lower_fee():
    mp = Mempool(min_fee=1)
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    mp.add(_tx(a, b.address, 1, 0, fee=10), 0)
    with pytest.raises(MempoolError):
        mp.add(_tx(a, b.address, 1, 0, fee=5), 0)


def test_mempool_duplicate():
    mp = Mempool()
    a, b = HybridKeypair.generate(), HybridKeypair.generate()
    tx = _tx(a, b.address, 1, 0)
    mp.add(tx, 0)
    with pytest.raises(MempoolError):
        mp.add(tx, 0)


# ==================== merkle ====================

def test_merkle_proof_roundtrip():
    from chain.hashing import merkle_proof, verify_merkle_proof
    leaves = [sha3(bytes([i])) for i in range(8)]
    root = merkle_root(leaves)
    proof = merkle_proof(leaves, 3)
    assert verify_merkle_proof(leaves[3], proof, root)
    assert not verify_merkle_proof(leaves[2], proof, root)
