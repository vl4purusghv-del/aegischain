"""Тесты персистентности цепочки и восстановления после перезапуска."""

from __future__ import annotations

import time

from chain.block import Block, BlockHeader, next_timestamp
from chain.chain import Chain
from chain.keys import HybridKeypair
from chain.store import load_chain, save_chain

U = 100_000_000
CID = "store-test"


def _mine(chain, txs, miner):
    tip = chain.best_block()
    b = Block(BlockHeader(1, tip.header.height + 1, tip.hash(), "", next_timestamp(tip.header.timestamp),
                          1, 0, miner.address), txs)
    b.header.merkle_root = b.merkle_root(); b.mine()
    return b


def test_snapshot_roundtrip(tmp_path):
    miner = HybridKeypair.generate()
    chain = Chain.create(CID, {miner.address: 1000 * U})
    chain.expected_difficulty = lambda parent: 1
    for _ in range(3):
        chain.add_block(_mine(chain, [], miner))
    bal = chain.balance(miner.address)
    tip = chain.best_block().hash()

    path = tmp_path / "c.json"
    save_chain(chain, path)
    restored = load_chain(path)
    assert restored is not None
    assert restored.best_block().hash() == tip
    assert restored.balance(miner.address) == bal
    restored.check_supply_invariant()


def test_corrupt_version_rejected(tmp_path):
    import json
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"version": 999, "blocks": []}))
    import pytest
    from chain.errors import ChainError
    with pytest.raises(ChainError):
        load_chain(p)


def test_service_restart_preserves_balances(tmp_path):
    from app.services.chain_service import ChainService, UNIT

    s1 = ChainService(data_dir=str(tmp_path))
    a = s1.create_wallet()
    s1.faucet_drip(a, 100 * UNIT)
    s1.mine()
    bal = s1.balance(a)
    height = s1.height
    miner_addr = s1.miner.address

    # «перезапуск» — новый экземпляр с тем же каталогом
    s2 = ChainService(data_dir=str(tmp_path))
    assert s2.balance(a) == bal
    assert s2.height == height
    assert s2.miner.address == miner_addr
    s2.chain.check_supply_invariant()
    assert s2.chain.audit_supply()["ok"]
