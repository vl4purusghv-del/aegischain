"""
AegisChain — сервис узла (синглтон в памяти): цепочка, мемпул, майнер.
"""

from __future__ import annotations

import threading

from chain.chain import MAX_SUPPLY, UNIT, Chain, block_subsidy, minted_before
from chain.errors import ChainError
from chain.keys import HybridKeypair
from chain.mempool import Mempool
from chain.miner import mine_and_add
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
    def __init__(self):
        self._lock = threading.RLock()
        # ключи узла (майнер) — создаются при старте
        self.miner = HybridKeypair.generate(height=6)
        self.faucet = HybridKeypair.generate(height=6)
        self.wallets: dict[str, HybridKeypair] = {}
        self.chain = Chain.create(CHAIN_ID, {self.faucet.address: PREMINE}, genesis_ts=0.0)
        self.mempool = Mempool()

    # ---------------- кошельки ----------------

    def create_wallet(self) -> str:
        with self._lock:
            kp = HybridKeypair.generate(height=6)
            self.wallets[kp.address] = kp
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
            mined = minted_before(tip.header.height + 1)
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
                    "mined": mined,
                    "remaining": max(0, MAX_SUPPLY - mined),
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
            return block.to_dict()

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
            return self.chain.add_block(block)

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
