import asyncio, os, tempfile
TMP = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TMP}/a.db"
os.environ["SHIELD_DATA_DIR"] = TMP
os.environ["SECRET_KEY"] = "x" * 40
os.environ["RATE_LIMIT_PER_MINUTE"] = "50"
os.environ["APP_ENV"] = "test"
import httpx
from app.main import app

async def main():
    tr = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
            codes = []
            for _ in range(70):
                r = await c.post("/api/v1/chain/block", json={"tx": {"junk": "x"}})
                codes.append(r.status_code)
            print("block: 200/400 =", codes.count(200) + codes.count(400), "429 =", codes.count(429))
            codes = []
            for _ in range(20):
                r = await c.post("/api/v1/chain/vote", json={"height": 1, "hash": "a"*64, "validator": "x", "signature": {}})
                codes.append(r.status_code)
            print("vote after block: 429 =", codes.count(429))

asyncio.run(main())
