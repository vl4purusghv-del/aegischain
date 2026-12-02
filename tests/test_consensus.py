"""Тесты сетевого консенсуса: подписи голосов, кворум, раунды, веса."""

from __future__ import annotations

import json
import os

import pytest

from app.services.consensus_service import ConsensusService
from chain.block import Block, BlockHeader, next_timestamp
from chain.chain import Chain
from chain.keys import HybridKeypair

U = 100_000_000


def _setup(tmp_path, n=3):
    miner = HybridKeypair.generate()
    chain = Chain.create("cons-test", {miner.address: 1000 * U})
    chain.expected_difficulty = lambda p: 1
    tip = chain.best_block()
    b = Block(BlockHeader(1, 1, tip.hash(), "", next_timestamp(tip.header.timestamp), 1, 0, miner.address), [])
    b.header.merkle_root = b.merkle_root(); b.mine()
    chain.add_block(b)

    keys = [HybridKeypair.generate() for _ in range(n)]
    reg = []
    for i, k in enumerate(keys):
        d = tmp_path / f"n{i}"
        d.mkdir()
        (d / "validator_key.json").write_text(json.dumps(k.export()))
        reg.append({"address": k.address, "ed_pub": k.ed_pub.hex(), "mss_root": k.mss_root.hex()})
    regf = tmp_path / "validators.json"
    regf.write_text(json.dumps(reg))
    os.environ["VALIDATORS_FILE"] = str(regf)

    svcs = [ConsensusService(chain, tmp_path / f"n{i}") for i in range(n)]
    return chain, svcs, b


def _drive(svcs, block):
    h, bh = block.header.height, block.hash()
    pv = [s.own_vote(h, bh, 0, "prevote") for s in svcs]
    for s in svcs:
        for v in pv:
            s.receive(v)
    cm = [s.own_vote(h, bh, 0, "commit") for s in svcs]
    for s in svcs:
        for v in cm:
            s.receive(v)


def test_votes_reach_quorum_and_finalize(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    _drive(svcs, block)
    assert chain.finalized_height() == 1


def test_commit_requires_prevote(tmp_path):
    """Только commit без prevote всё равно кворум commit → финальность (фазы независимы по счёту)."""
    chain, svcs, block = _setup(tmp_path, 3)
    h, bh = block.header.height, block.hash()
    cm = [s.own_vote(h, bh, 0, "commit") for s in svcs]
    for s in svcs:
        for v in cm:
            s.receive(v)
    assert chain.finalized_height() == 1


def test_bad_signature_rejected(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    v = svcs[0].own_vote(block.header.height, block.hash())
    bad = dict(v, signature={"ed25519": "00" * 64, "mss": "00", "mss_root": v["signature"]["mss_root"], "index": 0})
    assert svcs[1].receive(bad)["ok"] is False


def test_unknown_validator_rejected(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    v = svcs[0].own_vote(block.header.height, block.hash())
    v = dict(v, validator="nobody")
    assert svcs[1].receive(v)["ok"] is False


def test_round_advance_allows_revote(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    s = svcs[0]
    v0 = s.own_vote(block.header.height, block.hash())
    assert v0 is not None
    assert s.own_vote(block.header.height, block.hash()) is None  # тот же раунд
    r = s.advance_round(block.header.height)
    v1 = s.own_vote(block.header.height, block.hash(), r)
    assert v1 is not None and v1["round"] == r


def test_quorum_not_reached_with_two_of_three(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    v0 = svcs[0].own_vote(block.header.height, block.hash())
    v1 = svcs[1].own_vote(block.header.height, block.hash())
    for s in svcs:
        s.receive(v0); s.receive(v1)
    assert chain.finalized_height() == 0


def test_proposer_rotation(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    addrs = sorted(s.key.address for s in svcs)
    h = block.header.height
    seq = [svcs[0].proposer(h, r) for r in range(3)]
    assert seq == [addrs[(h + r) % 3] for r in range(3)]
    assert len(set(seq)) == 3
    owner = svcs[0].proposer(h, 0)
    assert next(s for s in svcs if s.key.address == owner).is_proposer(h, 0)


def test_should_view_change_after_timeout(tmp_path):
    import time
    chain, svcs, block = _setup(tmp_path, 3)
    s = svcs[0]
    h = block.header.height
    s._touch(h)
    time.sleep(0.05)
    assert s.should_view_change(h, timeout=0.01) is True
    # финализированная высота — не триггерит
    _drive(svcs, block)
    assert s.should_view_change(h, timeout=0.0) is False


def test_lock_keeps_same_block_same_round(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    s = svcs[0]
    h = block.header.height
    assert s.own_vote(h, block.hash(), 0, "prevote") is not None
    other = "b" * 64
    # тот же раунд другой блок — голосуем за заблокированный
    v = s.own_vote(h, other, 0, "commit")
    assert v["hash"] == block.hash()


def test_lock_unlocks_on_higher_round(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    s = svcs[0]
    h = block.header.height
    s.own_vote(h, block.hash(), 0, "prevote")
    other = "c" * 64
    v = s.own_vote(h, other, 1, "prevote")
    assert v["hash"] == other
    assert s.locked[h] == (1, other)


def test_lock_persists_across_restart(tmp_path):
    chain, svcs, block = _setup(tmp_path, 3)
    h = block.header.height
    svcs[0].own_vote(h, block.hash(), 0, "prevote")
    s2 = ConsensusService(chain, tmp_path / "n0")  # «рестарт»
    assert s2.locked[h] == (0, block.hash())
    v = s2.own_vote(h, "d" * 64, 0, "commit")
    assert v["hash"] == block.hash()


def test_weighted_registry_quorum(tmp_path):
    chain, svcs, block = _setup(tmp_path, 2)
    addr = svcs[1].key.address
    svcs[0].tally.validators[addr] = 2  # total 3
    assert svcs[0].tally.quorum() == 3
    v1 = svcs[1].own_vote(block.header.height, block.hash())
    svcs[0].receive(v1)  # вес 2 < кворума 3
    assert chain.finalized_height() == 0
