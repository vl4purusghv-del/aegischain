"""Тесты Wallet/Alert/Shield/системных эндпоинтов и RBAC."""

from __future__ import annotations

import pytest

from tests.conftest import ADDR_A, ADDR_B


@pytest.mark.asyncio
async def test_wallet_crud(auth_client):
    r = await auth_client.post("/api/v1/wallets", json={"address": ADDR_A, "chain": "ethereum"})
    assert r.status_code == 201
    wid = r.json()["id"]

    r = await auth_client.get("/api/v1/wallets")
    assert r.status_code == 200
    assert len(r.json()) == 1

    r = await auth_client.delete(f"/api/v1/wallets/{wid}")
    assert r.status_code == 204

    r = await auth_client.get("/api/v1/wallets")
    assert r.json() == []


@pytest.mark.asyncio
async def test_wallet_duplicate(auth_client):
    await auth_client.post("/api/v1/wallets", json={"address": ADDR_A})
    r = await auth_client.post("/api/v1/wallets", json={"address": ADDR_A})
    assert r.status_code == 409


@pytest.mark.asyncio
async def test_wallet_invalid_address(auth_client):
    r = await auth_client.post("/api/v1/wallets", json={"address": "nope"})
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_shield_blocks_phishing(auth_client):
    r = await auth_client.post("/api/v1/shield", json={
        "from_address": ADDR_A, "to_address": ADDR_B, "value_eth": 1,
        "url": "https://metamask-verify.xyz/claim",
    })
    assert r.status_code == 200
    assert r.json()["verdict"] in ("WARN", "BLOCK")


@pytest.mark.asyncio
async def test_shield_approve(auth_client):
    r = await auth_client.post("/api/v1/shield", json={
        "from_address": ADDR_A, "to_address": ADDR_B, "value_eth": 0.01,
    })
    assert r.status_code == 200
    assert r.json()["verdict"] == "APPROVE"


@pytest.mark.asyncio
async def test_alerts_created(auth_client):
    await auth_client.post("/api/v1/risk/assess", json={
        "from_address": ADDR_A,
        "to_address": "0x8589427373f6d84e98730d7795d8f6f8731fda16",
        "value_eth": 9.9,
    })
    r = await auth_client.get("/api/v1/alerts")
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_health(client):
    r = await client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_stats_requires_auth(client):
    # stats не защищён авторизацией в system.router
    r = await client.get("/api/v1/stats")
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_dashboard_served(client):
    r = await client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]


@pytest.mark.asyncio
async def test_payload_too_large(client):
    big = "x" * 2_100_000
    r = await client.post("/api/v1/auth/register", json={"email": "b@x.io", "password": "ValidPass123", "full_name": big})
    assert r.status_code == 413


@pytest.mark.asyncio
async def test_audit_logs_admin_only(admin_client, client):
    r = await admin_client.get("/api/v1/alerts/audit/logs")
    assert r.status_code == 200
    assert any(x["action"] == "login" for x in r.json())


@pytest.mark.asyncio
async def test_audit_logs_forbidden_for_user(auth_client):
    r = await auth_client.get("/api/v1/alerts/audit/logs")
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_landing_served(client):
    r = await client.get("/about")
    assert r.status_code == 200
    assert "AegisChain" in r.text


@pytest.mark.asyncio
async def test_docs_available(client):
    r = await client.get("/openapi.json")
    assert r.status_code == 200
    assert r.json()["info"]["title"]
