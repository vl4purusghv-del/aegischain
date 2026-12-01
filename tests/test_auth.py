"""Тесты аутентификации и API-ключей."""

from __future__ import annotations

import pytest


@pytest.mark.asyncio
async def test_register_and_login(client):
    r = await client.post("/api/v1/auth/register", json={
        "email": "new@test.io", "password": "ValidPass123",
    })
    assert r.status_code == 201
    assert r.json()["email"] == "new@test.io"

    r = await client.post("/api/v1/auth/login", json={
        "email": "new@test.io", "password": "ValidPass123",
    })
    assert r.status_code == 200
    assert "access_token" in r.json()


@pytest.mark.asyncio
async def test_register_duplicate(client):
    payload = {"email": "dup@test.io", "password": "ValidPass123"}
    assert (await client.post("/api/v1/auth/register", json=payload)).status_code == 201
    assert (await client.post("/api/v1/auth/register", json=payload)).status_code == 409


@pytest.mark.asyncio
async def test_register_weak_password(client):
    r = await client.post("/api/v1/auth/register", json={
        "email": "weak@test.io", "password": "onlyletters",
    })
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_login_wrong_password(client):
    await client.post("/api/v1/auth/register", json={
        "email": "x@test.io", "password": "ValidPass123",
    })
    r = await client.post("/api/v1/auth/login", json={
        "email": "x@test.io", "password": "WrongPass123",
    })
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_me_requires_auth(client):
    assert (await client.get("/api/v1/auth/me")).status_code == 401


@pytest.mark.asyncio
async def test_me_ok(auth_client):
    r = await auth_client.get("/api/v1/auth/me")
    assert r.status_code == 200
    assert r.json()["email"] == "user@test.io"


@pytest.mark.asyncio
async def test_refresh_flow(client):
    await client.post("/api/v1/auth/register", json={
        "email": "r@test.io", "password": "ValidPass123",
    })
    login = await client.post("/api/v1/auth/login", json={
        "email": "r@test.io", "password": "ValidPass123",
    })
    refresh = login.json()["refresh_token"]
    r = await client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert r.status_code == 200
    assert "access_token" in r.json()


@pytest.mark.asyncio
async def test_api_key_auth(auth_client):
    r = await auth_client.post("/api/v1/api-keys", json={"name": "ci"})
    assert r.status_code == 201
    full_key = r.json()["full_key"]

    r2 = await auth_client.get("/api/v1/auth/me", headers={"Authorization": "", "X-API-Key": full_key})
    assert r2.status_code == 200
    assert r2.json()["email"] == "user@test.io"
