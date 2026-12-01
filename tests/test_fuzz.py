"""Фаззинг правил валидации цепочки: случайные мутации не должны валить узел."""

from __future__ import annotations

import random
import time

from chain.block import Block, BlockHeader, next_timestamp
from chain.chain import Chain
from chain.errors import ChainError
from chain.keys import HybridKeypair
from chain.transaction import Transaction

U = 100_000_000
CID = "fuzz"


def _chain():
    miner = HybridKeypair.generate(height=7)
    chain = Chain.create(CID, {miner.address: 100_000 * U})
    chain.expected_difficulty = lambda parent: 1  # фиксируем сложность ради скорости фаззинга
    for _ in range(3):
        tip = chain.best_block()
        b = Block(BlockHeader(1, tip.header.height + 1, tip.hash(), "", next_timestamp(tip.header.timestamp),
                              1, 0, miner.address), [])
        b.header.merkle_root = b.merkle_root(); b.mine()
        chain.add_block(b)
    return chain, miner


def _signed(kp, to, amt, nonce):
    return Transaction(sender=kp.address, recipient=to, amount=amt, fee=1, nonce=nonce, chain_id=CID).sign(kp)


def _block(chain, miner, txs):
    tip = chain.best_block()
    b = Block(BlockHeader(1, tip.header.height + 1, tip.hash(), "", next_timestamp(tip.header.timestamp),
                          chain.expected_difficulty(tip), 0, miner.address), txs)
    b.header.merkle_root = b.merkle_root()
    return b


def _mutate_tx(tx: Transaction, rng: random.Random):
    choice = rng.randrange(8)
    if choice == 0:
        tx.amount += rng.randint(-10**9, 10**9)
    elif choice == 1:
        tx.fee = rng.randint(-5, 5)
    elif choice == 2:
        tx.nonce = rng.randint(0, 50)
    elif choice == 3:
        tx.chain_id = rng.choice(["aegis-mainnet-1", "x", ""])
    elif choice == 4:
        tx.signature["ed25519"] = "00" * 64
    elif choice == 5:
        tx.signature["mss"] = "00" * 20
    elif choice == 6:
        tx.memo = "z" * rng.randint(0, 500)
    else:
        tx.timestamp += rng.uniform(-100, 100)


def test_fuzz_transactions_do_not_crash():
    rng = random.Random(1337)
    chain, miner = _chain()
    a, b = HybridKeypair.generate(height=7), HybridKeypair.generate(height=7)
    # финансируем a
    chain.add_block(_block(chain, miner, [_signed(miner, a.address, 1000 * U, 0)]).mine() or _block(chain, miner, []))
    for i in range(100):
        tx = _signed(a, b.address, rng.randint(1, 100), rng.randint(0, 20))
        if rng.random() < 0.6:
            _mutate_tx(tx, rng)
        blk = _block(chain, miner, [tx])
        blk.header.merkle_root = blk.merkle_root()
        blk.mine()
        try:
            chain.add_block(blk)
        except ChainError:
            pass  # ожидаемо
        except Exception as e:  # неожиданно
            raise AssertionError(f"unexpected {type(e).__name__}: {e}") from e


def test_fuzz_block_header_fields():
    rng = random.Random(7)
    chain, miner = _chain()
    for _ in range(100):
        blk = _block(chain, miner, [])
        choice = rng.randrange(6)
        if choice == 0:
            blk.header.difficulty = rng.choice([0, 1, 2])
        elif choice == 1:
            blk.header.height = rng.randint(0, 500)
        elif choice == 2:
            blk.header.timestamp = rng.uniform(-10, time.time() + 10_000)
        elif choice == 3:
            blk.header.prev_hash = "0" * 64
        elif choice == 4:
            blk.header.nonce = rng.randint(0, 10**9)
        else:
            blk.header.merkle_root = "f" * 64
        try:
            blk.mine()
        except ChainError:
            pass
        try:
            chain.add_block(blk)
        except ChainError:
            pass
        except Exception as e:
            raise AssertionError(f"unexpected {type(e).__name__}: {e}") from e


def test_fuzz_never_breaks_invariant():
    rng = random.Random(99)
    chain, miner = _chain()
    a = HybridKeypair.generate(height=7)
    for i in range(30):
        amt = rng.randint(1, 50 * U)
        tx = _signed(miner, a.address, amt, chain.nonce_of(miner.address))
        blk = _block(chain, miner, [tx])
        blk.header.merkle_root = blk.merkle_root()
        blk.mine()
        try:
            chain.add_block(blk)
        except ChainError:
            pass
    chain.check_supply_invariant()
