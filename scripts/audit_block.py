"""Репро: синхронные тяжёлые ручки блокируют event loop (health висит)."""
import asyncio
import time

import httpx

B = "http://127.0.0.1:8512"


async def main():
    for _ in range(40):
        try:
            if (await httpx.AsyncClient().get(B + "/api/v1/health", timeout=2)).status_code == 200:
                break
        except Exception:
            await asyncio.sleep(1)
    async with httpx.AsyncClient(timeout=120) as c:
        await c.post(B + "/api/v1/auth/register", json={"email": "l@x.io", "password": "Str0ngPass1"})
        tok = (await c.post(B + "/api/v1/auth/login", json={"email": "l@x.io", "password": "Str0ngPass1"})).json()["access_token"]
        h = {"Authorization": "Bearer " + tok}

        async def lat():
            t = time.time()
            await c.get(B + "/api/v1/health")
            return time.time() - t

        idle = [await lat() for _ in range(10)]
        print("idle health mean s:", round(sum(idle) / len(idle), 4))

        code = "pragma solidity ^0.8.0;\ncontract C{\n" + "\n".join(
            f"function f{i}(address a) public {{ (bool ok,) = a.call{{value:1}}(\"\"); require(ok); }}" for i in range(400)
        ) + "\n}"
        task = asyncio.create_task(c.post(B + "/api/v1/privacy/confidential/commit", headers=h,
                                          json={"amount": 5}))
        t0 = time.time()
        await asyncio.sleep(0.02)
        during = [await lat() for _ in range(10)]
        r = await task
        print("conf-commit status:", r.status_code, "elapsed:", round(time.time() - t0, 3))
        print("during health mean s:", round(sum(during) / len(during), 4), "max:", round(max(during), 4))

asyncio.run(main())
