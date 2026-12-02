"""Тесты исправлений аудита API/P2P (A3–A5, A6/A7, A8, A11–A13)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.config import settings
from app.database import async_session_factory
from app.models import ApiKey, User


async def _user_row(email: str) -> User:
    async with async_session_factory() as db:
        return (await db.execute(select(User).where(User.email == email))).scalar_one()


async def test_read_scope_cannot_write(auth_client):
    k = (await auth_client.post("/api/v1/api-keys", json={"name": "ro", "scopes": "read"})).json()
    r = await auth_client.post("/api/v1/chain/mine", headers={"X-API-Key": k["full_key"], "Authorization": ""})
    assert r.status_code == 403


async def test_write_scope_can_write(auth_client):
    k = (await auth_client.post("/api/v1/api-keys", json={"name": "rw", "scopes": "write"})).json()
    r = await auth_client.post("/api/v1/chain/mine", headers={"X-API-Key": k["full_key"], "Authorization": ""})
    assert r.status_code == 200


async def test_expired_key_rejected(auth_client):
    k = (await auth_client.post("/api/v1/api-keys", json={"name": "old"})).json()
    async with async_session_factory() as db:
        key = (await db.execute(select(ApiKey).where(ApiKey.prefix == k["prefix"]))).scalar_one()
        key.expires_at = datetime.now(timezone.utc) - timedelta(days=1)
        await db.commit()
    r = await auth_client.get("/api/v1/auth/me", headers={"X-API-Key": k["full_key"], "Authorization": ""})
    assert r.status_code == 401


async def test_quota_persisted_and_enforced(auth_client):
    u = await _user_row("user@test.io")
    async with async_session_factory() as db:
        u = await db.get(User, u.id)
        u.api_quota_per_day = 1
        u.api_calls_today = 0
        await db.commit()
    assert (await auth_client.get("/api/v1/auth/me")).status_code == 200
    assert (await auth_client.get("/api/v1/auth/me")).status_code == 429
    async with async_session_factory() as db:
        assert (await db.get(User, u.id)).api_calls_today == 1


async def test_peer_url_validation(client):
    assert (await client.post("/api/v1/network/peers", json={"url": "1.2.3.4:8443"})).status_code == 422
    assert (await client.post("/api/v1/network/peers", json={"url": "ftp://x-host"})).status_code == 422
    r = await client.post("/api/v1/network/peers", json={"url": "http://1.2.3.4:8443/x#f"})
    assert r.status_code == 200
    assert r.json()["ok"] is True


async def test_node_token_enforced(client, monkeypatch):
    monkeypatch.setattr(settings, "NODE_TOKEN", "s3cret")
    assert (await client.post("/api/v1/network/peers", json={"url": "http://1.2.3.4:8443"})).status_code == 403
    r = await client.post("/api/v1/network/peers", json={"url": "http://1.2.3.4:8443"},
                          headers={"X-Node-Token": "s3cret"})
    assert r.status_code == 200


async def test_bad_block_transactions_type(auth_client):
    r = await auth_client.post("/api/v1/chain/block", json={"tx": {
        "header": {"version": 1, "height": 1, "prev_hash": "0" * 64, "merkle_root": "",
                   "timestamp": 1.0, "difficulty": 1, "nonce": 0, "miner": "m", "state_root": ""},
        "transactions": [1, 2]}})
    assert r.status_code == 400


async def test_notes_require_auth_and_owner(client, auth_client):
    import httpx
    from app.main import app

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as anon:
        # второй пользователь
        await anon.post("/api/v1/auth/register", json={"email": "other@test.io", "password": "Str0ngPass1"})
        tok = (await anon.post("/api/v1/auth/login", json={"email": "other@test.io", "password": "Str0ngPass1"})).json()["access_token"]
        other = {"Authorization": "Bearer " + tok}

        sid = (await auth_client.post("/api/v1/privacy/stealth")).json()["stealth_id"]
        idx = (await auth_client.post("/api/v1/privacy/deposit", json={"stealth_id": sid, "amount": 1})).json()["index"]

        assert (await anon.get(f"/api/v1/privacy/notes/{sid}")).status_code == 401
        assert (await anon.get(f"/api/v1/privacy/notes/{sid}", headers=other)).status_code == 403
        assert (await auth_client.get(f"/api/v1/privacy/notes/{sid}")).status_code == 200
        assert (await anon.post("/api/v1/privacy/spend", headers=other, json={"stealth_id": sid, "index": idx})).status_code == 403


async def test_cors_no_wildcard_with_credentials(client):
    r = await client.get("/api/v1/health", headers={"Origin": "https://x.example"})
    assert r.headers.get("access-control-allow-origin") == "*"
    assert r.headers.get("access-control-allow-credentials") in (None, "false")
