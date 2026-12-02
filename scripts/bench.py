"""
Нагрузочно-фаззинговая проверка devnet: задержка submit→finalized (p50/p95/p99)
и устойчивость к мусорным сетевым сообщениям.

  python scripts/bench.py [tx_count]

Один хост; результаты условия печатаются. Не заменяет нагрузку публичной сети.
"""

from __future__ import annotations

import json
import os
import random
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import httpx

import devnet

TX = int(sys.argv[1]) if len(sys.argv) > 1 else 25
BASE = f"http://127.0.0.1:{devnet.PORTS[0]}"


def pct(vals: list[float], p: float) -> float:
    if not vals:
        return 0.0
    xs = sorted(vals)
    k = min(len(xs) - 1, int(round((p / 100) * (len(xs) - 1))))
    return xs[k]


def main() -> int:
    os.environ.setdefault("DEVNET_MAX_DIFFICULTY", "3")
    devnet.up()
    for p in devnet.PORTS:
        devnet._wait(p)
    httpx.post(BASE + "/api/v1/auth/register", json={"email": "b@x.io", "password": "Str0ngPass1"})
    tok = httpx.post(BASE + "/api/v1/auth/login", json={"email": "b@x.io", "password": "Str0ngPass1"}).json()["access_token"]
    h = {"Authorization": "Bearer " + tok}
    a = httpx.post(BASE + "/api/v1/chain/wallet", headers=h).json()["address"]
    b = httpx.post(BASE + "/api/v1/chain/wallet", headers=h).json()["address"]
    httpx.post(BASE + "/api/v1/chain/faucet", headers=h, json={"address": a})
    httpx.post(BASE + "/api/v1/chain/mine", headers=h, timeout=120)

    lat: list[float] = []
    finalized = 0
    accepted = 0
    for i in range(TX):
        r = httpx.post(BASE + "/api/v1/chain/tx/sign", headers=h,
                       json={"wallet": a, "recipient": b, "amount": 0.001, "fee": 0.0001})
        if r.status_code != 200:
            continue
        accepted += 1
        txid = r.json()["txid"]
        t0 = time.time()
        httpx.post(BASE + "/api/v1/chain/mine", headers=h, timeout=120)
        while time.time() - t0 < 30:
            st = httpx.get(f"{BASE}/api/v1/chain/tx/{txid}/status", timeout=10).json()
            if st["finalized"]:
                lat.append(time.time() - t0)
                finalized += 1
                break
            if st["status"] == "unknown":
                break
            time.sleep(0.2)

    # сетевой фазз: мусорные tx/блоки
    fuzz_ok = 0
    for _ in range(150):
        junk = os.urandom(random.randint(0, 200)).hex()
        try:
            if random.random() < 0.5:
                r = httpx.post(BASE + "/api/v1/chain/tx/raw", headers=h, json={"tx": {"junk": junk}})
            else:
                r = httpx.post(BASE + "/api/v1/chain/block", json={"tx": {"junk": junk}})
            if r.status_code < 500:
                fuzz_ok += 1
        except httpx.HTTPError:
            pass
    health_ok = httpx.get(BASE + "/api/v1/health").status_code == 200

    out = {
        "tx_submitted": TX, "accepted": accepted, "finalized": finalized,
        "p50_s": round(pct(lat, 50), 3), "p95_s": round(pct(lat, 95), 3),
        "p99_s": round(pct(lat, 99), 3),
        "mean_s": round(statistics.mean(lat), 3) if lat else 0.0,
        "fuzz_non5xx": fuzz_ok, "fuzz_total": 150, "health_after": health_ok,
        "nodes": len(devnet.PORTS), "host": "localhost",
    }
    print(json.dumps(out, indent=2))
    devnet.down()
    return 0 if (finalized > 0 and health_ok and fuzz_ok > 140) else 1


if __name__ == "__main__":
    sys.exit(main())
