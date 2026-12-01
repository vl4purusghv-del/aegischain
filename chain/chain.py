"""
AegisChain — состояние и правила консенсуса.

Защиты:
  • выбор ветки по накопленной работе (не по длине) — против selfish mining;
  • лимит глубины реорганизации — финальность;
  • median-time-past — против time-warp;
  • nonce-учёт — против replay/double-spend;
  • проверка подписи и баланса на каждом блоке.
Состояние кешируется по хешу блока, поэтому смена ветки не требует пересчёта вручную.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from chain.block import (
    GENESIS_PREV,
    Block,
    BlockHeader,
    median_time_past,
    retarget,
    timestamp_ok,
)
from chain.errors import BlockValidationError, InsufficientFunds, ReplayError, TxValidationError
from chain.hashing import sha3
from chain.transaction import Transaction

# ==================== Токеномика ====================
# В 10 раз больше биткоина, но всё так же дефицитно: жёсткий предел и halving.
UNIT = 100_000_000
MAX_SUPPLY = 210_000_000 * UNIT      # 210 млн AEG (vs 21 млн BTC)
INITIAL_SUBSIDY = 50 * UNIT          # AEG за блок
HALVING_INTERVAL = 210_000           # блоков между halving (~ как у BTC эпохи)
HALVING_EPOCHS = 64


def block_subsidy(height: int) -> int:
    if height <= 0:
        return 0
    epoch = height // HALVING_INTERVAL
    if epoch >= HALVING_EPOCHS:
        return 0
    return INITIAL_SUBSIDY >> epoch


def minted_before(height: int) -> int:
    """Сколько уже намайнено до высоты height (детерминированно)."""
    total = 0
    for h in range(1, height):
        total += block_subsidy(h)
        if total >= MAX_SUPPLY:
            return MAX_SUPPLY
    return min(total, MAX_SUPPLY)


@dataclass
class Account:
    balance: int = 0
    nonce: int = 0


@dataclass
class Chain:
    chain_id: str
    max_reorg_depth: int = 100
    finality_depth: int = 6
    blocks: dict[str, Block] = field(default_factory=dict)
    height_index: dict[int, list[str]] = field(default_factory=dict)
    _state_cache: dict[str, dict[str, Account]] = field(default_factory=dict)
    finalized_hash: str = ""
    premine: int = 0

    # ---------------- genesis ----------------

    @classmethod
    def create(cls, chain_id: str, genesis_alloc: dict[str, int], genesis_ts: float = 0.0) -> "Chain":
        c = cls(chain_id=chain_id)
        c.premine = sum(genesis_alloc.values())
        header = BlockHeader(
            version=1, height=0, prev_hash=GENESIS_PREV,
            merkle_root=sha3(b"genesis").hex(), timestamp=genesis_ts,
            difficulty=1, nonce=0, miner="GENESIS",
        )
        block = Block(header)
        c.blocks[block.hash()] = block
        c.height_index.setdefault(0, []).append(block.hash())
        c._state_cache[block.hash()] = {a: Account(b, 0) for a, b in genesis_alloc.items()}
        return c

    # ---------------- состояние ----------------

    def genesis_hash(self) -> str:
        return self.height_index[0][0]

    def max_height(self) -> int:
        return max(self.height_index) if self.height_index else 0

    def ancestors(self, block: Block) -> list[Block]:
        out = []
        cur = block
        while cur.header.height > 0:
            cur = self.blocks[cur.header.prev_hash]
            out.append(cur)
        return out

    def cumulative_work(self, block: Block) -> int:
        return sum(16 ** b.header.difficulty for b in [block, *self.ancestors(block)])

    def best_block(self) -> Block:
        """Ветка с максимальной накопленной работой (тай-брейк — меньший хеш)."""
        best: Block | None = None
        best_key: tuple[int, str] | None = None
        for b in self.blocks.values():
            key = (self.cumulative_work(b), b.hash())
            if best_key is None or key[0] > best_key[0] or (key[0] == best_key[0] and key[1] < best_key[1]):
                best, best_key = b, key
        assert best is not None
        return best

    def tip(self) -> Block:  # обратная совместимость
        return self.best_block()

    def state_at(self, block_hash: str) -> dict[str, Account]:
        if block_hash in self._state_cache:
            return self._state_cache[block_hash]
        block = self.blocks[block_hash]
        if block.header.height == 0:
            raise BlockValidationError("genesis has no cached state")
        state = {k: Account(v.balance, v.nonce) for k, v in self.state_at(block.header.prev_hash).items()}
        self._apply_txs(state, block)
        self._state_cache[block_hash] = state
        return state

    def balance(self, address: str) -> int:
        return self.state_at(self.best_block().hash()).get(address, Account()).balance

    def nonce_of(self, address: str) -> int:
        return self.state_at(self.best_block().hash()).get(address, Account()).nonce

    def audit_supply(self) -> dict:
        """Аудит эмиссии: балансы == премайн + намайнено - сожжено."""
        tip = self.best_block()
        state = self.state_at(tip.hash())
        total = sum(a.balance for a in state.values())
        minted = min(minted_before(tip.header.height + 1), MAX_SUPPLY)
        burned = 0
        for b in [tip, *self.ancestors(tip)]:
            for tx in b.transactions:
                burned += tx.fee - tx.fee // 2
        expected = self.premine + minted - burned
        return {
            "total_balances": total,
            "premine": self.premine,
            "minted": minted,
            "burned": burned,
            "expected": expected,
            "ok": total == expected,
            "finalized_height": self.finalized_height(),
        }

    def check_supply_invariant(self) -> None:
        audit = self.audit_supply()
        if not audit["ok"]:
            raise BlockValidationError(
                f"supply invariant broken: total={audit['total_balances']} expected={audit['expected']}"
            )

    # ---------------- применение транзакций ----------------

    def _apply_txs(self, state: dict[str, Account], block: Block) -> None:
        work = {k: Account(v.balance, v.nonce) for k, v in state.items()}
        for tx in block.transactions:
            self._apply_tx(work, tx)
        # coinbase: субсидия (с учётом cap) + половина комиссий; половина сжигается
        height = block.header.height
        subsidy = min(block_subsidy(height), MAX_SUPPLY - minted_before(height))
        fees = sum(tx.fee for tx in block.transactions)
        reward = subsidy + fees // 2
        if reward:
            work.setdefault(block.header.miner, Account()).balance += reward
        state.clear()
        state.update(work)

    def _apply_tx(self, state: dict[str, Account], tx: Transaction) -> None:
        if tx.chain_id != self.chain_id:
            raise TxValidationError("wrong chain_id")
        if not tx.verify():
            raise TxValidationError("bad signature")
        if tx.amount < 0 or tx.fee < 0:
            raise TxValidationError("negative amount/fee")
        acc = state.setdefault(tx.sender, Account())
        if tx.nonce != acc.nonce:
            raise ReplayError(f"nonce mismatch: got {tx.nonce}, want {acc.nonce}")
        cost = tx.amount + tx.fee
        if acc.balance < cost:
            raise InsufficientFunds("insufficient funds")
        acc.balance -= cost
        acc.nonce += 1
        state.setdefault(tx.recipient, Account()).balance += tx.amount

    # ---------------- проверка ----------------

    def validate_block(self, block: Block, now: float | None = None) -> None:
        h = block.header
        if h.height == 0:
            raise BlockValidationError("cannot append genesis")
        if h.prev_hash not in self.blocks:
            raise BlockValidationError("unknown prev_hash")
        parent = self.blocks[h.prev_hash]
        if h.height != parent.header.height + 1:
            raise BlockValidationError("bad height")
        if block.hash() in self.blocks:
            raise BlockValidationError("duplicate block")
        if block.merkle_root() != h.merkle_root:
            raise BlockValidationError("bad merkle root")
        block.validate_pow()
        if not timestamp_ok(h.timestamp, now):
            raise BlockValidationError("timestamp too far in future")
        window = [parent.header.timestamp, *[b.header.timestamp for b in self.ancestors(parent)[:10]]]
        if h.timestamp <= median_time_past(window):
            raise BlockValidationError("timestamp <= median time past")
        expected = self.expected_difficulty(parent)
        if h.difficulty != expected:
            raise BlockValidationError(f"bad difficulty: got {h.difficulty}, want {expected}")
        state = {k: Account(v.balance, v.nonce) for k, v in self.state_at(parent.hash()).items()}
        senders: set[str] = set()
        for tx in block.transactions:
            self._apply_tx(state, tx)
            if tx.sender in senders:
                raise BlockValidationError("duplicate sender in block")
            senders.add(tx.sender)
        if len(block.transactions) > 1000:
            raise BlockValidationError("block too large")

    def expected_difficulty(self, parent: Block) -> int:
        if parent.header.height == 0:
            return 1
        if parent.header.height % 10 != 0 or parent.header.height < 10:
            return parent.header.difficulty
        start = self.blocks[parent.header.prev_hash]
        for _ in range(9):
            start = self.blocks[start.header.prev_hash]
        elapsed = parent.header.timestamp - start.header.timestamp
        return retarget(parent.header.difficulty, elapsed, 10)

    # ---------------- финальность (анти-51%) ----------------

    def finalized_height(self) -> int:
        if not self.finalized_hash or self.finalized_hash not in self.blocks:
            return 0
        return self.blocks[self.finalized_hash].header.height

    def is_finalized(self, block_hash: str) -> bool:
        b = self.blocks.get(block_hash)
        return b is not None and b.header.height <= self.finalized_height()

    def _advance_finality(self) -> None:
        cur = self.best_block()
        for _ in range(self.finality_depth):
            if cur.header.height == 0:
                return
            cur = self.blocks[cur.header.prev_hash]
        if cur.header.height > self.finalized_height():
            self.finalized_hash = cur.hash()

    # ---------------- добавление ----------------

    def add_block(self, block: Block, now: float | None = None) -> bool:
        self.validate_block(block, now)
        best = self.best_block()
        current_best_work = self.cumulative_work(best)
        new_work = self.cumulative_work(block)

        if new_work > current_best_work:
            parent = self.blocks[block.header.prev_hash]
            fork_ancestor = self._common_ancestor(parent, best)
            depth = best.header.height - fork_ancestor.header.height
            if depth > self.max_reorg_depth:
                return False
            # нельзя откатывать уже финализированные блоки
            if fork_ancestor.header.height < self.finalized_height():
                return False

        bh = block.hash()
        self.blocks[bh] = block
        self.height_index.setdefault(block.header.height, []).append(bh)
        if new_work > current_best_work:
            self._advance_finality()
        return True

    def _common_ancestor(self, a: Block, b: Block) -> Block:
        seen: dict[int, Block] = {}
        cur = a
        while True:
            seen[cur.header.height] = cur
            if cur.header.height == 0:
                break
            cur = self.blocks[cur.header.prev_hash]
        cur = b
        while cur.header.height not in seen or seen[cur.header.height].hash() != cur.hash():
            if cur.header.height == 0:
                return cur
            cur = self.blocks[cur.header.prev_hash]
        return cur
