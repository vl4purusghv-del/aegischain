"""Тесты приватности: stealth-адреса и shielded-пул."""

from __future__ import annotations

import os

import pytest

from chain.privacy import (
    Note,
    ShieldedPool,
    StealthKeypair,
    commit,
    make_stealth_output,
    nullifier_of,
    recover_stealth_tag,
)


def test_stealth_tag_recovered_by_recipient():
    r = StealthKeypair.generate()
    eph_pub, tag = make_stealth_output(r.pub)
    assert recover_stealth_tag(r, eph_pub) == tag


def test_stealth_distinct_outputs():
    r = StealthKeypair.generate()
    _, t1 = make_stealth_output(r.pub)
    _, t2 = make_stealth_output(r.pub)
    assert t1 != t2  # одноразовость


def test_commit_deterministic():
    tag, salt = os.urandom(32), os.urandom(16)
    assert commit(5, tag, salt) == commit(5, tag, salt)
    assert commit(5, tag, salt) != commit(6, tag, salt)


def test_nullifier_deterministic():
    c, s = os.urandom(32), os.urandom(32)
    assert nullifier_of(c, s) == nullifier_of(c, s)


def test_pool_deposit_and_spend():
    pool = ShieldedPool.create()
    note = Note(amount=100, tag=os.urandom(32), salt=os.urandom(16), owner_secret=os.urandom(32))
    idx = pool.deposit(note)
    root = pool.root()
    proof = pool.proof_for(idx)
    assert pool.spend(note, idx, root, proof) == 100


def test_pool_double_spend_rejected():
    pool = ShieldedPool.create()
    note = Note(42, os.urandom(32), os.urandom(16), os.urandom(32))
    idx = pool.deposit(note)
    root = pool.root()
    proof = pool.proof_for(idx)
    pool.spend(note, idx, root, proof)
    with pytest.raises(ValueError):
        pool.spend(note, idx, root, proof)


def test_pool_bad_proof_rejected():
    pool = ShieldedPool.create()
    n1 = Note(10, os.urandom(32), os.urandom(16), os.urandom(32))
    n2 = Note(20, os.urandom(32), os.urandom(16), os.urandom(32))
    pool.deposit(n1)
    idx2 = pool.deposit(n2)
    proof2 = pool.proof_for(idx2)
    wrong = Note(99, os.urandom(32), os.urandom(16), os.urandom(32))
    with pytest.raises(ValueError):
        pool.spend(wrong, idx2, pool.root(), proof2)


def test_pool_unknown_root_rejected():
    pool = ShieldedPool.create()
    note = Note(1, os.urandom(32), os.urandom(16), os.urandom(32))
    idx = pool.deposit(note)
    proof = pool.proof_for(idx)
    with pytest.raises(ValueError):
        pool.spend(note, idx, b"\x00" * 32, proof)


# ==================== API ====================

@pytest.mark.asyncio
async def test_privacy_api_flow(auth_client):
    s = await auth_client.post("/api/v1/privacy/stealth")
    assert s.status_code == 201
    sid = s.json()["stealth_id"]

    d = await auth_client.post("/api/v1/privacy/deposit", json={"stealth_id": sid, "amount": 3})
    assert d.status_code == 200
    idx = d.json()["index"]

    notes = await auth_client.get(f"/api/v1/privacy/notes/{sid}")
    assert notes.status_code == 200 and len(notes.json()) == 1

    sp = await auth_client.post("/api/v1/privacy/spend", json={"stealth_id": sid, "index": idx})
    assert sp.status_code == 200
    assert sp.json()["amount"] > 0


@pytest.mark.asyncio
async def test_privacy_api_double_spend(auth_client):
    sid = (await auth_client.post("/api/v1/privacy/stealth")).json()["stealth_id"]
    idx = (await auth_client.post("/api/v1/privacy/deposit", json={"stealth_id": sid, "amount": 1})).json()["index"]
    rest = await auth_client.get("/api/v1/privacy/pool")
    await auth_client.post("/api/v1/privacy/spend", json={"stealth_id": sid, "index": idx})
    r = await auth_client.post("/api/v1/privacy/spend", json={"stealth_id": sid, "index": idx})
    assert r.status_code == 400
