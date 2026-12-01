"""
AegisChain — мемпул.

Защиты:
  • лимит размера и минимальная комиссия (антиспам/DoS);
  • приоритет по комиссии за байт;
  • replace-by-fee при конфликте nonce;
  • дедупликация по txid (анти-malleability/double-submit).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from chain.errors import MempoolError, TxValidationError
from chain.transaction import Transaction

DEFAULT_MAX_SIZE = 5000
MIN_FEE = 1


@dataclass
class Mempool:
    max_size: int = DEFAULT_MAX_SIZE
    min_fee: int = MIN_FEE
    _pool: dict[str, Transaction] = field(default_factory=dict)

    def size(self) -> int:
        return len(self._pool)

    def add(self, tx: Transaction, current_nonce: int) -> None:
        if not tx.verify():
            raise TxValidationError("bad signature")
        if tx.fee < self.min_fee:
            raise MempoolError(f"fee below minimum ({self.min_fee})")
        tid = tx.txid()
        if tid in self._pool:
            raise MempoolError("duplicate txid")
        if tx.nonce < current_nonce:
            raise MempoolError("stale nonce (already mined/replaced)")

        # replace-by-fee при том же (sender, nonce)
        for other_id, other in list(self._pool.items()):
            if other.sender == tx.sender and other.nonce == tx.nonce:
                if tx.fee <= other.fee:
                    raise MempoolError("RBF: existing tx has >= fee")
                del self._pool[other_id]
                break

        if len(self._pool) >= self.max_size:
            # вытесняем самую дешёвую транзакцию, если новая дороже
            cheapest_id = min(self._pool, key=lambda k: self._pool[k].fee)
            if tx.fee <= self._pool[cheapest_id].fee:
                raise MempoolError("mempool full, fee too low")
            del self._pool[cheapest_id]
        self._pool[tid] = tx

    def select(self, limit: int = 1000) -> list[Transaction]:
        """Отбирает транзакции по убыванию комиссии, по одной на (sender, nonce)."""
        ordered = sorted(self._pool.values(), key=lambda t: (-t.fee, t.timestamp))
        chosen: list[Transaction] = []
        seen: set[tuple[str, int]] = set()
        for tx in ordered:
            key = (tx.sender, tx.nonce)
            if key in seen:
                continue
            seen.add(key)
            chosen.append(tx)
            if len(chosen) >= limit:
                break
        return chosen

    def remove(self, txids: list[str]) -> None:
        for tid in txids:
            self._pool.pop(tid, None)

    def purge_stale(self, nonces: dict[str, int]) -> None:
        for tid, tx in list(self._pool.items()):
            if tx.nonce < nonces.get(tx.sender, 0):
                del self._pool[tid]

    def all(self) -> list[Transaction]:
        return list(self._pool.values())
