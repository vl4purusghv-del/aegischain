import asyncio, os, tempfile, time, hashlib
TMP = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TMP}/a.db"
os.environ["SHIELD_DATA_DIR"] = TMP
os.environ["SECRET_KEY"] = "x" * 40
os.environ["APP_ENV"] = "test"
import httpx
from app.main import app

def mine(h, prev, merkle=None, diff=1):
    merkle = merkle or hashlib.sha3_256(b"").hexdigest()
    ts = time.time(); n = 0
    def dg(n):
        return hashlib.sha3_256(f"AEGIS-BLOCK-v1|1|{h}|{prev}|{merkle}|{ts:.6f}|{diff}|{n}|aegis1{'a'*24}|".encode()).hexdigest()
    while not dg(n).startswith("0"*diff):
        n += 1
    return {"header": {"version": 1, "height": h, "prev_hash": prev, "merkle_root": merkle,
            "timestamp": ts, "difficulty": diff, "nonce": n, "miner": "aegis1"+"a"*24, "state_root": ""},
            "transactions": []}

async def main():
    tr = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
            info = (await c.get("/api/v1/chain/info")).json()
            prev, h = info["tip"], info["height"] + 1
            b = mine(h, prev)
            b["transactions"] = {}        # не список
            r = await c.post("/api/v1/chain/block", json={"tx": b})
            print("transactions={} ->", r.status_code, str(r.text)[:100])
            b2 = mine(h, prev)
            b2["transactions"] = [1, 2]   # элементы не dict
            r = await c.post("/api/v1/chain/block", json={"tx": b2})
            print("transactions=[1,2] ->", r.status_code, str(r.text)[:100])
            r = await c.post("/api/v1/chain/block", json={"tx": {"header": b["header"]}})
            print("no transactions key ->", r.status_code, str(r.text)[:80])

asyncio.run(main())
