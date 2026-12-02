import asyncio, os, tempfile
TMP = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TMP}/a.db"
os.environ["SHIELD_DATA_DIR"] = TMP
os.environ["SECRET_KEY"] = "x" * 40
os.environ["APP_ENV"] = "test"
import httpx
from app.main import app

async def reg(c, e):
    await c.post("/api/v1/auth/register", json={"email": e, "password": "Str0ngPass1"})
    t = (await c.post("/api/v1/auth/login", json={"email": e, "password": "Str0ngPass1"})).json()["access_token"]
    return {"Authorization": "Bearer " + t}

async def main():
    tr = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
            a = await reg(c, "alice@x.io")
            b = await reg(c, "bob@x.io")
            sid = (await c.post("/api/v1/privacy/stealth", headers=a)).json()["stealth_id"]
            idx = (await c.post("/api/v1/privacy/deposit", headers=a, json={"stealth_id": sid, "amount": 3})).json()["index"]
            notes_anon = await c.get(f"/api/v1/privacy/notes/{sid}")
            print("notes anon:", notes_anon.status_code, notes_anon.json())
            sp = await c.post("/api/v1/privacy/spend", headers=b, json={"stealth_id": sid, "index": idx})
            print("spend Alice's note by Bob:", sp.status_code, sp.json())

asyncio.run(main())
