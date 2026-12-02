import asyncio, os, tempfile
TMP = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TMP}/a.db"
os.environ["SHIELD_DATA_DIR"] = TMP
os.environ["SECRET_KEY"] = "x" * 40
os.environ["APP_ENV"] = "test"
import httpx
from app.main import app

async def main():
    tr = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=tr, base_url="http://t") as c:
            for u in ("ftp://x", "1.2.3.4:8443", "http://x/#frag", "http://u:p@host"):
                r = await c.post("/api/v1/network/peers", json={"url": u})
                print(repr(u), r.status_code, r.json())
            r = await c.post("/api/v1/chain/sync", json={"peers": ["ftp://1.2.3.4", "bad url"]})
            print("sync bad:", r.status_code, r.json())

asyncio.run(main())
