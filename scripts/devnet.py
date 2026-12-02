"""
Локальный 4-узловой devnet (разные порты/каталоги/БД, mesh-сиды).

  python scripts/devnet.py up
  python scripts/devnet.py status
  python scripts/devnet.py down
  python scripts/devnet.py check     # e2e: сходимость, отказ узла, догон

Один хост ≠ децентрализация; это проверка сетевой синхронизации.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / "data" / "devnet"
PORTS = [int(x) for x in os.getenv("DEVNET_PORTS", "8501,8502,8503,8504").split(",")]
DOCKER = os.getenv("DEVNET_DOCKER") == "1"


def _kill(pid: int | None):
    if pid is None:
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True)
    else:
        import signal
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def _stop_node(i: int):
    if DOCKER:
        subprocess.run(["docker", "compose", "-f", "docker-compose.devnet.yml", "stop", f"n{i}"],
                       cwd=ROOT, capture_output=True)
        return
    _kill(_pid(i))


def _start_node(i: int):
    if DOCKER:
        subprocess.run(["docker", "compose", "-f", "docker-compose.devnet.yml", "start", f"n{i}"],
                       cwd=ROOT, capture_output=True)
        return
    log = BASE / f"n{i}.log"
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(PORTS[i])],
                         cwd=ROOT, env=_env(i), stdout=open(log, "w"), stderr=subprocess.STDOUT)
    (BASE / f"n{i}.pid").write_text(str(p.pid))


def _env(i: int) -> dict:
    d = BASE / f"n{i}"
    d.mkdir(parents=True, exist_ok=True)
    peers = ",".join(f"http://127.0.0.1:{p}" for p in PORTS if p != PORTS[i])
    e = os.environ.copy()
    e["SHIELD_DATA_DIR"] = str(d)
    e.update({
        "DATABASE_URL": f"sqlite+aiosqlite:///{d / 'shield.db'}",
        "SEED_PEERS": peers,
        "VALIDATORS_FILE": str(BASE / "shared" / "validators.json"),
        "NODE_TOKEN": "devnet-node-token",
        "APP_ENV": "development",
        "SECRET_KEY": f"devnet-secret-{i}-" + "x" * 32,
    })
    return e


def _prepare_genesis():
    shared = BASE / "shared"
    shared.mkdir(parents=True, exist_ok=True)
    if not (shared / "chain_state.json").exists():
        env = os.environ.copy()
        env["SHIELD_DATA_DIR"] = str(shared)
        subprocess.run(
            [sys.executable, "-c", "from app.services.chain_service import ChainService; ChainService()"],
            cwd=ROOT, env=env, check=True, capture_output=True,
        )
    reg_file = shared / "validators.json"
    if not reg_file.exists():
        sys.path.insert(0, str(ROOT))
        from chain.keys import HybridKeypair
        reg = []
        for i in range(len(PORTS)):
            kp = HybridKeypair.generate(height=6)
            (BASE / f"n{i}").mkdir(parents=True, exist_ok=True)
            (BASE / f"n{i}" / "validator_key.json").write_text(json.dumps(kp.export()))
            reg.append({"address": kp.address, "ed_pub": kp.ed_pub.hex(), "mss_root": kp.mss_root.hex()})
        reg_file.write_text(json.dumps(reg))
    for i in range(len(PORTS)):
        d = BASE / f"n{i}"
        d.mkdir(parents=True, exist_ok=True)
        for name in ("chain_state.json", "node_keys.json"):
            (d / name).write_bytes((shared / name).read_bytes())


def up():
    _prepare_genesis()
    for i, port in enumerate(PORTS):
        log = BASE / f"n{i}.log"
        log.parent.mkdir(parents=True, exist_ok=True)
        p = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)],
            cwd=ROOT, env=_env(i), stdout=open(log, "w"), stderr=subprocess.STDOUT,
        )
        (BASE / f"n{i}.pid").write_text(str(p.pid))
        print(f"node{i} pid={p.pid} port={port}")


def _pid(i: int) -> int | None:
    f = BASE / f"n{i}.pid"
    return int(f.read_text()) if f.exists() else None


def down():
    for i in range(len(PORTS)):
        pid = _pid(i)
        if pid:
            _kill(pid)
            (BASE / f"n{i}.pid").unlink(missing_ok=True)
    print("stopped")


def status():
    for i, port in enumerate(PORTS):
        try:
            r = httpx.get(f"http://127.0.0.1:{port}/api/v1/chain/info", timeout=2)
            print(f"node{i} port={port} height={r.json()['height']}")
        except Exception as e:
            print(f"node{i} port={port} down ({type(e).__name__})")


def _wait(port: int, n: int = 40):
    for _ in range(n):
        try:
            if httpx.get(f"http://127.0.0.1:{port}/api/v1/health", timeout=2).status_code == 200:
                return
        except Exception:
            time.sleep(1)


def _height(port: int) -> int:
    return httpx.get(f"http://127.0.0.1:{port}/api/v1/chain/info", timeout=3).json()["height"]


def check(start: bool = True):
    if start:
        up()
    base = f"http://127.0.0.1:{PORTS[0]}"
    for p in PORTS:
        _wait(p)
    httpx.post(base + "/api/v1/auth/register", json={"email": "d@x.io", "password": "Str0ngPass1"})
    tok = httpx.post(base + "/api/v1/auth/login", json={"email": "d@x.io", "password": "Str0ngPass1"}).json()["access_token"]
    h = {"Authorization": "Bearer " + tok}

    for _ in range(3):
        httpx.post(base + "/api/v1/chain/mine", headers=h)
    time.sleep(12)
    heights = [_height(p) for p in PORTS]
    fin = [httpx.get(f"http://127.0.0.1:{p}/api/v1/chain/info", timeout=3).json()["finalized_height"] for p in PORTS]
    print("after mine:", heights, "finalized:", fin)
    ok1 = heights[0] >= 3 and all(x == heights[0] for x in heights)
    ok1f = any(f >= 1 for f in fin)

    # отказ узла 3
    _stop_node(3)
    for _ in range(2):
        httpx.post(base + "/api/v1/chain/mine", headers=h)
    time.sleep(12)
    live = [_height(p) for p in PORTS[:3]]
    print("node3 offline, live heights:", live)
    ok2 = all(x == live[0] for x in live) and live[0] >= heights[0] + 1

    # вернуть узел 3 и дождаться догона
    i = 3
    _start_node(3)
    _wait(PORTS[i])
    time.sleep(12)
    caught = _height(PORTS[i])
    print("node3 caught up to:", caught, "target", live[0])
    ok3 = caught >= live[0]

    # --- раздел 2+2: финальность должна остановиться ---
    def url(p):
        return f"http://127.0.0.1:{p}"

    def purl(i):
        return f"http://n{i}:8443" if DOCKER else url(PORTS[i])

    H = {"X-Node-Token": os.getenv("NODE_TOKEN", "devnet-node-token")}

    def rm_peer(i, j):
        httpx.delete(url(PORTS[i]) + "/api/v1/network/peers", params={"url": purl(j)}, timeout=3, headers=H)

    def add_peer(i, j):
        httpx.post(url(PORTS[i]) + "/api/v1/network/peers", json={"url": purl(j)}, timeout=3, headers=H)

    groups = [{0, 1}, {2, 3}]
    for grp in groups:
        for a in grp:
            for b in set(range(4)) - grp:
                rm_peer(a, b)
    time.sleep(2)
    base_h = _height(PORTS[0])
    for _ in range(2):
        httpx.post(base + "/api/v1/chain/mine", headers=h)
    time.sleep(12)
    hA = max(_height(PORTS[0]), _height(PORTS[1]))
    hB = max(_height(PORTS[2]), _height(PORTS[3]))
    fin_split = max(httpx.get(url(p) + "/api/v1/chain/info", timeout=3).json()["finalized_height"] for p in PORTS)
    print("partition A/B heights:", hA, hB, "finalized:", fin_split)
    ok4 = hA > base_h and hB == base_h and fin_split <= live[0]

    # --- лечение + новый раунд ---
    for a in range(4):
        for b in range(4):
            if a != b:
                add_peer(a, b)
    time.sleep(6)
    rounds = [httpx.get(url(p) + "/api/v1/chain/consensus", timeout=3).json().get("round", 0) for p in PORTS]
    target_round = max(rounds) + 1
    for p in PORTS:
        httpx.post(url(p) + "/api/v1/chain/round", json={"height": hA, "round": target_round}, timeout=3, headers=H)
    time.sleep(14)
    fin_after = httpx.get(url(PORTS[0]) + "/api/v1/chain/info", timeout=3).json()["finalized_height"]
    print("after heal finalized:", fin_after)
    ok5 = fin_after >= base_h + 1

    ok = ok1 and ok1f and ok2 and ok3 and ok4 and ok5
    print("RESULT", "OK" if ok else "FAIL",
          f"| finality={ok1f} split_halt={ok4} heal_resume={ok5}")
    return 0 if ok else 1


def up_docker():
    _prepare_genesis()
    subprocess.run(["docker", "compose", "-f", "docker-compose.devnet.yml", "up", "-d", "--build"], cwd=ROOT)


def down_docker():
    subprocess.run(["docker", "compose", "-f", "docker-compose.devnet.yml", "down"], cwd=ROOT)


def check_docker():
    return check(start=False)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    sys.exit({"up": up, "down": down, "status": status, "check": check,
              "up-docker": up_docker, "down-docker": down_docker,
              "check-docker": check_docker}[cmd]() or 0)
