"""Pytest конфигурация и фикстуры."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./data/test_shield.db")
os.environ.setdefault("RATE_LIMIT_PER_MINUTE", "10000")

import pytest
import pytest_asyncio
import httpx

from app import security
from app.database import Base, engine, async_session_factory
from app.main import app
from app.models import User


@pytest_asyncio.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture(autouse=True)
async def _fresh_db():
    import shutil
    from app.config import settings
    for sub in ("behavioral_profiles", "wallet_profiles"):
        shutil.rmtree(settings.DATA_DIR / sub, ignore_errors=True)
    # сброс персистентной цепочки и синглтона сервиса
    for name in ("chain_state.json", "node_keys.json", "checkpoints.json"):
        (settings.DATA_DIR / name).unlink(missing_ok=True)
    try:
        import app.services.chain_service as cs
        cs._service = None
        import app.services.consensus_service as cons
        cons._service = None
    except Exception:
        pass
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)


@pytest_asyncio.fixture
async def client():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def auth_client(client):
    """Клиент с залогиненным пользователем."""
    r = await client.post("/api/v1/auth/register", json={
        "email": "user@test.io", "password": "Str0ngPass123",
    })
    assert r.status_code == 201, r.text
    r = await client.post("/api/v1/auth/login", json={
        "email": "user@test.io", "password": "Str0ngPass123",
    })
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    client.headers["Authorization"] = f"Bearer {token}"
    yield client


@pytest_asyncio.fixture
async def admin_client(client):
    async with async_session_factory() as db:
        user = User(
            email="admin@test.io",
            hashed_password=security.hash_password("Str0ngPass123"),
            role="admin",
        )
        db.add(user)
        await db.commit()
    r = await client.post("/api/v1/auth/login", json={
        "email": "admin@test.io", "password": "Str0ngPass123",
    })
    client.headers["Authorization"] = f"Bearer {r.json()['access_token']}"
    yield client


ADDR_A = "0x" + "1" * 40
ADDR_B = "0x" + "2" * 40
