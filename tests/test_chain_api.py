"""Тесты API AegisChain (через сервис узла)."""

from __future__ import annotations

import pytest


@pytest.mark.asyncio
async def test_chain_info(auth_client):
    r = await auth_client.get("/api/v1/chain/info")
    assert r.status_code == 200
    assert r.json()["height"] >= 0


@pytest.mark.asyncio
async def test_wallet_faucet_mine_flow(auth_client):
    a = await auth_client.post("/api/v1/chain/wallet")
    assert a.status_code == 201
    addr = a.json()["address"]

    r = await auth_client.post("/api/v1/chain/faucet", json={"address": addr})
    assert r.status_code == 200

    r = await auth_client.post("/api/v1/chain/mine")
    assert r.status_code == 200
    assert r.json()["header"]["height"] >= 1

    r = await auth_client.get(f"/api/v1/chain/balance/{addr}")
    assert r.status_code == 200
    assert r.json()["balance_units"] > 0


@pytest.mark.asyncio
async def test_sign_and_send(auth_client):
    a = (await auth_client.post("/api/v1/chain/wallet")).json()["address"]
    b = (await auth_client.post("/api/v1/chain/wallet")).json()["address"]
    await auth_client.post("/api/v1/chain/faucet", json={"address": a})
    await auth_client.post("/api/v1/chain/mine")

    r = await auth_client.post("/api/v1/chain/tx/sign", json={
        "wallet": a, "recipient": b, "amount": 5, "fee": 0.0001,
    })
    assert r.status_code == 200
    assert "txid" in r.json()


@pytest.mark.asyncio
async def test_send_unknown_wallet(auth_client):
    r = await auth_client.post("/api/v1/chain/tx/sign", json={
        "wallet": "aegis1deadbeefdeadbeefdeadbeefdeadbeefdead",
        "recipient": "aegis1deadbeefdeadbeefdeadbeefdeadbeefdead",
        "amount": 1,
    })
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_wallet_requires_auth(client):
    r = await client.post("/api/v1/chain/wallet")
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_supply_audit(auth_client):
    await auth_client.post("/api/v1/chain/mine")
    r = await auth_client.get("/api/v1/chain/supply-audit")
    assert r.status_code == 200
    assert r.json()["ok"] is True


@pytest.mark.asyncio
async def test_chain_info_has_finality(auth_client):
    r = await auth_client.get("/api/v1/chain/info")
    assert r.status_code == 200
    assert "finalized_height" in r.json()


@pytest.mark.asyncio
async def test_consensus_status_disabled_without_registry(auth_client):
    r = await auth_client.get("/api/v1/chain/consensus")
    assert r.status_code == 200
    assert r.json()["enabled"] is False


@pytest.mark.asyncio
async def test_vote_unknown_validator(auth_client):
    r = await auth_client.post("/api/v1/chain/vote", json={
        "height": 1, "hash": "a" * 64, "validator": "nope", "signature": {}})
    assert r.json()["ok"] is False


@pytest.mark.asyncio
async def test_checkpoint_flow(auth_client):
    await auth_client.post("/api/v1/chain/mine")
    cp = (await auth_client.post("/api/v1/chain/checkpoint")).json()
    lst = (await auth_client.get("/api/v1/chain/checkpoints")).json()
    assert any(c["hash"] == cp["hash"] for c in lst)
    r = await auth_client.get(f"/api/v1/chain/checkpoint/verify?height={cp['height']}&hash={cp['hash']}")
    assert r.json()["ok"] is True
    r = await auth_client.get(f"/api/v1/chain/checkpoint/verify?height={cp['height']}&hash={'0'*64}")
    assert r.json()["ok"] is False


@pytest.mark.asyncio
async def test_tx_status_lifecycle(auth_client):
    a = (await auth_client.post("/api/v1/chain/wallet")).json()["address"]
    b = (await auth_client.post("/api/v1/chain/wallet")).json()["address"]
    await auth_client.post("/api/v1/chain/faucet", json={"address": a})
    await auth_client.post("/api/v1/chain/mine")

    r = await auth_client.post("/api/v1/chain/tx/sign", json={"wallet": a, "recipient": b, "amount": 5, "fee": 0.0001})
    txid = r.json()["txid"]

    st = await auth_client.get(f"/api/v1/chain/tx/{txid}/status")
    assert st.json()["status"] == "submitted"
    assert st.json()["finalized"] is False

    await auth_client.post("/api/v1/chain/mine")
    st = await auth_client.get(f"/api/v1/chain/tx/{txid}/receipt")
    assert st.json()["status"] == "mined"
    assert st.json()["confirmations"] >= 1
    assert st.json()["finalized"] is False

    for _ in range(7):
        await auth_client.post("/api/v1/chain/mine")
    st = await auth_client.get(f"/api/v1/chain/tx/{txid}/status")
    assert st.json()["finalized"] is True
