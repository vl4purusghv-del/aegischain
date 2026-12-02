"""
AegisChain — сервис узла (синглтон в памяти): цепочка, мемпул, майнер.
"""

from __future__ import annotations

import json
import os
import threading

import httpx

from chain.chain import MAX_SUPPLY, UNIT, Chain, block_subsidy, emitted_before, emission_capacity
from chain.errors import ChainError
from chain.keys import HybridKeypair
from chain.mempool import Mempool
from chain.miner import mine_and_add
from chain.store import load_chain, save_chain
from chain.transaction import Transaction
from chain.wallet import Wallet

CHAIN_ID = "aegis-mainnet-1"
PREMINE = 1_000_000 * UNIT  # резерв faucet/гранты (учтён в cap)


def kp_sign_tx(kp, chain_id, recipient, amount, fee, nonce, memo="", secret=""):
    tx = Transaction(sender=kp.address, recipient=recipient, amount=amount,
                     fee=fee, nonce=nonce, chain_id=chain_id, memo=memo)
    if secret:
        tx.set_commit(secret)
    tx.sign(kp)
    return tx


class ChainService:
    def __init__(self, data_dir: str | None = None):
        import json
        import os
        from pathlib import Path

        self._lock = threading.RLock()
        self._dir = Path(data_dir or os.getenv("SHIELD_DATA_DIR") or (Path(__file__).resolve().parent.parent.parent / "data"))
        self._dir.mkdir(parents=True, exist_ok=True)
        self._chain_file = self._dir / "chain_state.json"
        self._keys_file = self._dir / "node_keys.json"

        loaded = load_chain(self._chain_file) if self._chain_file.exists() else None
        if loaded is not None and self._keys_file.exists():
            self.chain = loaded
            keys = json.loads(self._keys_file.read_text(encoding="utf-8"))
            self.miner = HybridKeypair.import_key(keys["miner"])
            self.faucet = HybridKeypair.import_key(keys["faucet"])
            self.wallets = {a: HybridKeypair.import_key(k) for a, k in keys.get("wallets", {}).items()}
        else:
            self.miner = HybridKeypair.generate(height=6)
            self.faucet = HybridKeypair.generate(height=6)
            self.wallets = {}
            self.chain = Chain.create(CHAIN_ID, {self.faucet.address: PREMINE}, genesis_ts=0.0)
            self._save()
        self.mempool = Mempool()
        self._save()

    def _cp_path(self):
        return self._dir / "checkpoints.json"

    def _load_cp(self) -> list[dict]:
        p = self._cp_path()
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return []
        return []

    def add_checkpoint(self) -> dict:
        with self._lock:
            tip = self.chain.best_block()
            cp = {"height": tip.header.height, "hash": tip.hash(),
                  "finalized_height": self.chain.finalized_height()}
            cps = self._load_cp()
            if not any(c["height"] == cp["height"] and c["hash"] == cp["hash"] for c in cps):
                cps.append(cp)
                self._cp_path().write_text(json.dumps(cps), encoding="utf-8")
            return cp

    def list_checkpoints(self) -> list[dict]:
        return self._load_cp()

    def verify_checkpoint(self, height: int, block_hash: str) -> bool:
        with self._lock:
            for bh in self.chain.height_index.get(height, []):
                if bh == block_hash:
                    return True
            return False

    def consensus(self):
        from app.services.consensus_service import get_consensus
        return get_consensus(self.chain, self._dir)

    def peer_urls(self) -> list[str]:
        from chain.p2p import manager
        return [p.url for p in manager.live() if p.direction == "out"]

    def _save(self) -> None:
        import json
        import os

        save_chain(self.chain, self._chain_file)
        keys = {
            "miner": self.miner.export(),
            "faucet": self.faucet.export(),
            "wallets": {a: k.export() for a, k in self.wallets.items()},
        }
        tmp = self._keys_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(keys), encoding="utf-8")
        os.replace(tmp, self._keys_file)

    # ---------------- кошельки ----------------

    def create_wallet(self) -> str:
        with self._lock:
            kp = HybridKeypair.generate(height=6)
            self.wallets[kp.address] = kp
            self._save()
            return kp.address

    def wallet(self, address: str) -> HybridKeypair | None:
        return self.wallets.get(address)

    # ---------------- вспомогательное ----------------

    @property
    def height(self) -> int:
        return self.chain.best_block().header.height

    def info(self) -> dict:
        with self._lock:
            tip = self.chain.best_block()
            emitted = emitted_before(tip.header.height + 1)
            audit = self.chain.audit_supply()
            return {
                "chain_id": self.chain.chain_id,
                "height": tip.header.height,
                "tip": tip.hash(),
                "finalized_height": self.chain.finalized_height(),
                "cumulative_work": str(self.chain.cumulative_work(tip)),
                "difficulty": tip.header.difficulty,
                "mempool_size": self.mempool.size(),
                "total_blocks": len(self.chain.blocks),
                "unit": UNIT,
                "supply_ok": audit["ok"],
                "tokenomics": {
                    "max_supply": MAX_SUPPLY,
                    "premine": PREMINE,
                    "issued": audit["issued"],
                    "burned": audit["burned"],
                    "outstanding": audit["outstanding"],
                    "capacity": emission_capacity(PREMINE),
                    "block_subsidy": block_subsidy(tip.header.height + 1),
                    "halving_interval": 210_000,
                },
            }

    def balance(self, address: str) -> int:
        with self._lock:
            return self.chain.balance(address)

    def nonce(self, address: str) -> int:
        with self._lock:
            return self.chain.nonce_of(address)

    # ---------------- транзакции ----------------

    def submit(self, tx: Transaction) -> str:
        with self._lock:
            nonce = self.chain.nonce_of(tx.sender)
            self.mempool.add(tx, nonce)
            return tx.txid()

    def mine(self, max_txs: int = 500) -> dict:
        with self._lock:
            block = mine_and_add(self.chain, self.mempool, self.miner.address, max_iters=2_000_000)
            self._save()
            return block.to_dict()

    def tx_status(self, txid: str) -> dict:
        with self._lock:
            if any(t.txid() == txid for t in self.mempool.all()):
                return {"txid": txid, "status": "submitted", "confirmations": 0,
                        "finalized": False, "block_hash": None, "height": None}
            for b in self.chain.blocks.values():
                for tx in b.transactions:
                    if tx.txid() == txid:
                        tip_h = self.chain.best_block().header.height
                        conf = tip_h - b.header.height + 1
                        final = b.header.height <= self.chain.finalized_height() and (
                            not self.chain.finalized_hash
                            or self.chain._has_ancestor(self.chain.blocks[self.chain.finalized_hash], b.hash())
                        )
                        return {
                            "txid": txid, "status": "finalized" if final else "mined",
                            "confirmations": conf, "finalized": final,
                            "block_hash": b.hash(), "height": b.header.height,
                        }
        return {"txid": txid, "status": "unknown", "confirmations": 0,
                "finalized": False, "block_hash": None, "height": None}

    def blocks_range(self, from_height: int, limit: int = 100) -> list[dict]:
        """Блоки лучшей ветки с высотой > from_height (для синхронизации)."""
        with self._lock:
            out = []
            for h in range(max(0, from_height + 1), self.chain.max_height() + 1):
                for bh in self.chain.height_index.get(h, []):
                    b = self.chain.blocks[bh]
                    out.append(b.to_dict())
                    if len(out) >= limit:
                        return out
            return out

    async def sync_from_peer(self, peer_url: str, timeout: float = 8.0) -> dict:
        """Подтянуть блоки с пира и добавить недостающие."""
        peer_url = peer_url.rstrip("/")
        start = self.height
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                r = await client.get(f"{peer_url}/api/v1/chain/blocks/range",
                                     params={"from": start, "limit": 100})
            if r.status_code != 200:
                return {"peer": peer_url, "added": 0, "error": f"HTTP {r.status_code}"}
            blocks = r.json()
        except httpx.HTTPError as e:
            return {"peer": peer_url, "added": 0, "error": str(e)}

        added = 0
        for bd in blocks:
            try:
                from chain.block import Block
                block = Block.from_dict(bd)
                if self.add_external_block(block):
                    added += 1
                    cons = self.consensus()
                    vote = cons.own_vote(block.header.height, block.hash())
                    if vote:
                        await cons.broadcast(vote, self.peer_urls())
            except Exception:
                continue
        return {"peer": peer_url, "added": added}

    def chain_dump(self, limit: int = 50) -> list[dict]:
        with self._lock:
            tip = self.chain.best_block()
            out = []
            cur = tip
            for _ in range(limit):
                out.append(cur.to_dict())
                if cur.header.height == 0:
                    break
                cur = self.chain.blocks[cur.header.prev_hash]
            return out

    def add_external_block(self, block) -> bool:
        with self._lock:
            ok = self.chain.add_block(block)
            if ok:
                self._save()
            return ok

    # ---------------- faucet ----------------

    def faucet_address(self) -> str:
        return self.faucet.address

    def faucet_drip(self, recipient: str, amount_units: int = 100 * UNIT) -> dict:
        with self._lock:
            kp = self.faucet
            nonce = self.chain.nonce_of(kp.address)
            tx = kp_sign_tx(kp, self.chain.chain_id, recipient, amount_units, fee=UNIT // 100, nonce=nonce)
            self.mempool.add(tx, nonce)
            return {"txid": tx.txid(), "amount_units": amount_units, "nonce": nonce}

    def sign_and_submit(self, address: str, recipient: str, amount_units: int, fee: int,
                        memo: str = "", secret: str = "") -> str:
        with self._lock:
            kp = self.wallets.get(address)
            if kp is None:
                raise ChainError("unknown wallet")
            nonce = self.chain.nonce_of(address)
            tx = kp_sign_tx(kp, self.chain.chain_id, recipient, amount_units, fee, nonce, memo, secret)
            self.mempool.add(tx, nonce)
            return tx.txid()


_service: ChainService | None = None


def get_chain_service() -> ChainService:
    global _service
    if _service is None:
        _service = ChainService()
    return _service
