"""Тесты движков: риск, фишинг, аудит, аномалии, поведение."""

from __future__ import annotations

import pytest

from tests.conftest import ADDR_A, ADDR_B


# ==================== Risk ====================

@pytest.mark.asyncio
async def test_risk_requires_auth(client):
    r = await client.post("/api/v1/risk/assess", json={
        "from_address": ADDR_A, "to_address": ADDR_B, "value_eth": 1,
    })
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_risk_safe_transfer(auth_client):
    r = await auth_client.post("/api/v1/risk/assess", json={
        "from_address": ADDR_A, "to_address": ADDR_B, "value_eth": 0.1, "gas_price_gwei": 20,
    })
    assert r.status_code == 200
    body = r.json()
    assert 0.0 <= body["risk_score"] <= 1.0
    assert body["risk_level"] in ("low", "medium", "high", "critical")


@pytest.mark.asyncio
async def test_risk_sanctioned_destination(auth_client):
    r = await auth_client.post("/api/v1/risk/assess", json={
        "from_address": ADDR_A,
        "to_address": "0x8589427373f6d84e98730d7795d8f6f8731fda16",
        "value_eth": 5,
    })
    assert r.status_code == 200
    assert "destination_is_sanctioned" in r.json()["flags"]


@pytest.mark.asyncio
async def test_risk_invalid_address(auth_client):
    r = await auth_client.post("/api/v1/risk/assess", json={
        "from_address": "0x123", "to_address": ADDR_B, "value_eth": 1,
    })
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_risk_batch_limit(auth_client):
    txs = [{"from_address": ADDR_A, "to_address": ADDR_B, "value_eth": 1} for _ in range(51)]
    r = await auth_client.post("/api/v1/risk/batch", json=txs)
    assert r.status_code == 400


@pytest.mark.asyncio
async def test_check_addresses(auth_client):
    r = await auth_client.post("/api/v1/risk/check-addresses", json=[
        "0x8589427373f6d84e98730d7795d8f6f8731fda16", ADDR_A,
    ])
    assert r.status_code == 200
    res = r.json()["results"]
    assert res[0]["known"] is True
    assert res[1]["known"] is False


# ==================== Phishing ====================

@pytest.mark.asyncio
async def test_phishing_valid(auth_client):
    r = await auth_client.post("/api/v1/phishing/check", json={"url": "https://metamask-verify.xyz/claim"})
    assert r.status_code == 200
    body = r.json()
    assert body["is_phishing"] is True
    assert body["confidence"] > 0.5


@pytest.mark.asyncio
async def test_phishing_legit(auth_client):
    r = await auth_client.post("/api/v1/phishing/check", json={"url": "https://app.uniswap.org/swap"})
    assert r.status_code == 200


# ==================== Audit ====================

VULN_CODE = """
pragma solidity ^0.8.0;
contract Vuln {
    function withdraw() public {
        (bool ok, ) = msg.sender.call{value: address(this).balance}("");
        require(ok);
    }
    function kill() public { selfdestruct(payable(msg.sender)); }
}
"""


@pytest.mark.asyncio
async def test_audit_finds_reentrancy(auth_client):
    r = await auth_client.post("/api/v1/audit/contract", json={
        "source_code": VULN_CODE, "language": "solidity",
    })
    assert r.status_code == 200
    ids = [v["id"] for v in r.json()["vulnerabilities"]]
    assert "SOL-001" in ids
    assert "SOL-004" in ids


@pytest.mark.asyncio
async def test_audit_empty_code(auth_client):
    r = await auth_client.post("/api/v1/audit/contract", json={"source_code": "x"})
    assert r.status_code == 200


# ==================== Anomaly ====================

@pytest.mark.asyncio
async def test_anomaly_huge_value(auth_client):
    r = await auth_client.post("/api/v1/anomaly/scan", json={
        "wallet_address": ADDR_A,
        "recent_transactions": [{
            "tx_hash": "0xabc", "to_address": ADDR_B, "value_eth": 5000,
            "timestamp": 1700000000, "from_address": ADDR_A,
        }],
    })
    assert r.status_code == 200
    types = [a["type"] for a in r.json()]
    assert "extreme_value" in types


# ==================== Behavioral ====================

def _ks_events(n=6):
    return [{
        "key": "a", "press_time_ms": i * 100.0, "release_time_ms": i * 100.0 + 80,
        "duration_ms": 80, "time_since_prev_ms": 100,
    } for i in range(n)]


def _ms_events(n=12):
    return [{
        "x": i * 5.0, "y": i * 3.0, "timestamp_ms": i * 16.0, "event_type": "move",
    } for i in range(n)]


@pytest.mark.asyncio
async def test_behavioral_enroll_verify(auth_client):
    r = await auth_client.post("/api/v1/behavioral/enroll", json={
        "user_id": "u1", "keystroke_events": _ks_events(), "mouse_events": _ms_events(),
    })
    assert r.status_code == 200
    assert r.json()["samples_collected"] == 1

    for _ in range(20):
        await auth_client.post("/api/v1/behavioral/enroll", json={
            "user_id": "u1", "keystroke_events": _ks_events(), "mouse_events": _ms_events(),
        })

    r = await auth_client.post("/api/v1/behavioral/verify", json={
        "user_id": "u1", "keystroke_events": _ks_events(), "mouse_events": _ms_events(),
    })
    assert r.status_code == 200
    assert "verified" in r.json()


@pytest.mark.asyncio
async def test_behavioral_verify_no_profile(auth_client):
    r = await auth_client.post("/api/v1/behavioral/verify", json={
        "user_id": "nobody", "keystroke_events": _ks_events(2), "mouse_events": _ms_events(2),
    })
    assert r.status_code == 200
    assert r.json()["verified"] is False
