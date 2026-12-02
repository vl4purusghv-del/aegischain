"""Репро для аудита API/P2P. Печатает FINDING/PASS с деталями."""
import asyncio
import os
import time
import tempfile
from datetime import datetime, timedelta, timezone

TMP = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TMP}/a.db"
os.environ["SHIELD_DATA_DIR"] = TMP
os.environ["RATE_LIMIT_PER_MINUTE"] = "50"
os.environ["SECRET_KEY"] = "x" * 40
os.environ["APP_ENV"] = "test"

import httpx
from app.main import app
from app.database import async_session_factory
from app.models import ApiKey, User
from sqlalchemy import select


async def main():
    tr = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
            print("== A. Публичные P2P-мутации (без auth) ==")
            r = await c.post("/api/v1/network/peers", json={"url": "http://1.2.3.4:8443"})
            print("add_peer anon:", r.status_code, r.json())
            r = await c.delete("/api/v1/network/peers", params={"url": "http://1.2.3.4:8443"})
            print("del_peer anon:", r.status_code)
            r = await c.post("/api/v1/chain/sync", json={"peers": ["http://127.0.0.1:1"]})
            print("sync anon:", r.status_code, str(r.json())[:90])

            print("\n== B. Публичные данные ==")
            for path in ("/api/v1/chain/blocks", "/api/v1/chain/supply-audit", "/api/v1/stats"):
                r = await c.get(path)
                print(path, r.status_code)

            print("\n== C. CORS ==")
            r = await c.get("/api/v1/health", headers={"Origin": "https://evil.example"})
            print("allow-origin:", r.headers.get("access-control-allow-origin"),
                  "| allow-credentials:", r.headers.get("access-control-allow-credentials"))

            print("\n== D. Agents auth ==")
            r = await c.post("/api/v1/agents/inspect-tx", json={"sender": "aegis1" + "a" * 24, "nonce": 0, "fee": 1})
            print("inspect-tx anon:", r.status_code)

            print("\n== E. Регистрация/логин ==")
            await c.post("/api/v1/auth/register", json={"email": "a@b.io", "password": "Str0ngPass1"})
            tok = (await c.post("/api/v1/auth/login", json={"email": "a@b.io", "password": "Str0ngPass1"})).json()["access_token"]
            h = {"Authorization": "Bearer " + tok}

            print("\n== F. API-ключ со scope=read выполняет mine (write) ==")
            k = (await c.post("/api/v1/api-keys", headers=h, json={"name": "ro", "scopes": "read"})).json()
            kh = {"X-API-Key": k["full_key"]}
            r = await c.post("/api/v1/chain/mine", headers=kh)
            print("mine с read-ключом:", r.status_code)

            print("\n== G. Истёкший API-ключ принимается ==")
            async with async_session_factory() as db:
                key = (await db.execute(select(ApiKey).where(ApiKey.prefix == k["prefix"]))).scalar_one()
                key.expires_at = datetime.now(timezone.utc) - timedelta(days=1)
                await db.commit()
            r = await c.get("/api/v1/auth/me", headers=kh)
            print("me с истёкшим ключом:", r.status_code)

            print("\n== H. Квота не персистится (обходится на не-пишущих ручках) ==")
            async with async_session_factory() as db:
                u = (await db.execute(select(User).where(User.email == "a@b.io"))).scalar_one()
                u.api_quota_per_day = 1
                u.api_calls_today = 0
                await db.commit()
            r1 = await c.get("/api/v1/auth/me", headers=h)
            r2 = await c.get("/api/v1/auth/me", headers=h)
            async with async_session_factory() as db:
                u = (await db.execute(select(User).where(User.email == "a@b.io"))).scalar_one()
                persisted = u.api_calls_today
            print("два запроса при квоте=1:", r1.status_code, r2.status_code, "| calls_today в БД:", persisted)

            print("\n== I. Блок без state_root принимается ==")
            import hashlib
            info = (await c.get("/api/v1/chain/info")).json()
            prev = info["tip"]
            h = info["height"] + 1
            diff = info["difficulty"]
            ts = time.time()
            nonce = 0
            merkle = hashlib.sha3_256(b"").hexdigest()
            def digest(n):
                s = f"AEGIS-BLOCK-v1|1|{h}|{prev}|{merkle}|{ts:.6f}|{diff}|{n}|aegis1{'a'*24}|"
                return hashlib.sha3_256(s.encode()).hexdigest()
            while not digest(nonce).startswith("0" * diff):
                nonce += 1
            blk = {"header": {"version": 1, "height": h, "prev_hash": prev, "merkle_root": merkle,
                              "timestamp": ts, "difficulty": diff, "nonce": nonce, "miner": "aegis1" + "a" * 24,
                              "state_root": ""}, "transactions": []}
            r = await c.post("/api/v1/chain/block", json={"tx": blk})
            print("block без state_root:", r.status_code, str(r.json())[:80])

            print("\n== J. Rate limit (лимит 50/мин) ==")
            codes = []
            for _ in range(60):
                rr = await c.get("/api/v1/health")
                codes.append(rr.status_code)
            print("всего 200:", codes.count(200), "| 429:", codes.count(429))

asyncio.run(main())
