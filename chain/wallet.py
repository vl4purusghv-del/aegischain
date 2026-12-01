"""AegisChain — кошелёк (гибридные ключи на диске) и подпись транзакций."""

from __future__ import annotations

import json
import os
from pathlib import Path

from chain.keys import HybridKeypair
from chain.transaction import Transaction


class Wallet:
    """Локальный кошелёк с пост-квантовыми ключами."""

    def __init__(self, keypair: HybridKeypair, path: Path | None = None):
        self.kp = keypair
        self.path = path

    @classmethod
    def create(cls, path: Path | None = None) -> "Wallet":
        w = cls(HybridKeypair.generate(), path)
        if path:
            w.save()
        return w

    @classmethod
    def load(cls, path: Path) -> "Wallet":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(HybridKeypair.import_key(data), Path(path))

    @property
    def address(self) -> str:
        return self.kp.address

    @property
    def leaves_left(self) -> int:
        return len(self.kp._mss.keypairs) - self.kp.next_leaf_index()

    def save(self) -> None:
        if not self.path:
            raise ValueError("no path set")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.path).write_text(json.dumps(self.kp.export(), indent=2), encoding="utf-8")
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def sign(self, chain_id: str, recipient: str, amount: int, fee: int, nonce: int,
             memo: str = "", secret: str = "") -> Transaction:
        tx = Transaction(
            sender=self.address, recipient=recipient, amount=amount,
            fee=fee, nonce=nonce, chain_id=chain_id, memo=memo,
        )
        if secret:
            tx.set_commit(secret)
        tx.sign(self.kp)
        if self.path:
            self.save()  # фиксируем расход leaf-индекса (one-time)
        return tx
