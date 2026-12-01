"""AegisChain — кошелёк (гибридные ключи на диске), подпись и зашифрованный backup."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

from chain.keys import HybridKeypair
from chain.transaction import Transaction

PBKDF2_ITERS = 200_000
SALT_LEN = 16


def _fernet(password: str, salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERS)
    return Fernet(base64.urlsafe_b64encode(kdf.derive(password.encode())))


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

    # ---------------- зашифрованный backup ----------------

    def export_encrypted(self, password: str) -> dict:
        salt = os.urandom(SALT_LEN)
        token = _fernet(password, salt).encrypt(json.dumps(self.kp.export()).encode())
        return {
            "version": 1,
            "kdf": f"pbkdf2-sha256-{PBKDF2_ITERS}",
            "salt": salt.hex(),
            "ciphertext": token.decode(),
        }

    @classmethod
    def load_encrypted(cls, blob: dict, password: str) -> "Wallet":
        if blob.get("version") != 1:
            raise ValueError("unsupported backup version")
        salt = bytes.fromhex(blob["salt"])
        try:
            raw = _fernet(password, salt).decrypt(blob["ciphertext"].encode())
        except InvalidToken:
            raise ValueError("wrong password or corrupt backup")
        return cls(HybridKeypair.import_key(json.loads(raw)))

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
