"""AegisChain — сборка и майнинг блоков из мемпула."""

from __future__ import annotations

import time

from chain.block import Block, BlockHeader, next_timestamp
from chain.chain import Chain
from chain.mempool import Mempool


def build_block(chain: Chain, mempool: Mempool, miner: str, limit: int = 500) -> Block:
    tip = chain.best_block()
    difficulty = chain.expected_difficulty(tip)
    header = BlockHeader(
        version=1, height=tip.header.height + 1, prev_hash=tip.hash(),
        merkle_root="", timestamp=next_timestamp(tip.header.timestamp), difficulty=difficulty,
        nonce=0, miner=miner,
    )
    txs = mempool.select(limit)
    block = Block(header, txs)
    block.header.merkle_root = block.merkle_root()
    block.header.state_root = chain.state_root(chain.preview_state(block))
    return block


def mine_and_add(chain: Chain, mempool: Mempool, miner: str, max_iters: int | None = None) -> Block:
    block = build_block(chain, mempool, miner)
    block.mine(max_iters=max_iters)
    chain.add_block(block)
    mempool.remove([tx.txid() for tx in block.transactions])
    mempool.purge_stale({a: chain.nonce_of(a) for a in {tx.sender for tx in block.transactions}})
    return block
