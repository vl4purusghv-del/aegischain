"""Тесты range-proofs (конфиденциальные суммы)."""

from __future__ import annotations

import pytest

from chain import range_proof as rp


def test_valid_proof_verifies():
    p = rp.prove(123456)
    assert rp.verify(p)
    assert rp._serialize(rp.commit(123456, p.blinding)) == p.c_sum


@pytest.mark.parametrize("v", [0, 1, 255, 256, 2**32, 2**64 - 1])
def test_edges_verify(v):
    assert rp.verify(rp.prove(v))


def test_tampered_scalar_rejected():
    p = rp.prove(500)
    s0, s1 = p.proof[0]
    p.proof[0] = ((s0 + 1) % rp.N, s1)
    assert not rp.verify(p)


def test_wrong_sum_rejected():
    p = rp.prove(500)
    p.c_sum = rp._serialize(rp.commit(999, p.blinding))
    assert not rp.verify(p)


def test_swapped_rings_rejected():
    p = rp.prove(777)
    a = p.proof[0]
    p.proof[0] = p.proof[1]
    p.proof[1] = a
    assert not rp.verify(p)


def test_value_out_of_range():
    with pytest.raises(ValueError):
        rp.prove(2**64)


def test_serialization_roundtrip():
    p = rp.prove(42)
    d = rp.proof_to_dict(p)
    p2 = rp.proof_from_dict(d)
    assert rp.verify(p2)


def test_commitment_binding():
    c1 = rp.commit(10, 111)
    c2 = rp.commit(10, 112)
    assert c1 != c2


# ==================== API ====================

@pytest.mark.asyncio
async def test_api_confidential_commit_verify(auth_client):
    r = await auth_client.post("/api/v1/privacy/confidential/commit", json={"amount": 5})
    assert r.status_code == 200
    body = r.json()
    v = await auth_client.post("/api/v1/privacy/confidential/verify", json=body)
    assert v.status_code == 200
    assert v.json()["valid"] is True


@pytest.mark.asyncio
async def test_api_confidential_batch(auth_client):
    r = await auth_client.post("/api/v1/privacy/confidential/commit-batch", json={"amounts": [1, 2, 3]})
    assert r.status_code == 200
    items = r.json()
    assert len(items) == 3
    v = await auth_client.post("/api/v1/privacy/confidential/verify-batch", json={"items": items})
    assert v.json()["valid"] is True
    items[0]["commitment"] = rp._serialize(rp.commit(9, 1)).hex()
    v = await auth_client.post("/api/v1/privacy/confidential/verify-batch", json={"items": items})
    assert v.json()["valid"] is False


@pytest.mark.asyncio
async def test_api_confidential_tamper(auth_client):
    r = await auth_client.post("/api/v1/privacy/confidential/commit", json={"amount": 5})
    body = r.json()
    body["commitment"] = rp._serialize(rp.commit(6, 1)).hex()
    v = await auth_client.post("/api/v1/privacy/confidential/verify", json=body)
    assert v.json()["valid"] is False
