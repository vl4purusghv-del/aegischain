"""Тесты кошелька: зашифрованный backup и восстановление."""

from __future__ import annotations

import pytest

from chain.wallet import Wallet


def test_encrypted_backup_roundtrip():
    w = Wallet.create()
    blob = w.export_encrypted("correct horse battery")
    w2 = Wallet.load_encrypted(blob, "correct horse battery")
    assert w2.address == w.address


def test_wrong_password_rejected():
    w = Wallet.create()
    blob = w.export_encrypted("pass-one")
    with pytest.raises(ValueError):
        Wallet.load_encrypted(blob, "pass-two")


def test_backup_not_plaintext():
    w = Wallet.create()
    blob = w.export_encrypted("pw")
    assert w.address not in blob["ciphertext"]
    assert blob["salt"]


def test_backup_has_salt_uniqueness():
    w = Wallet.create()
    a = w.export_encrypted("pw")
    b = w.export_encrypted("pw")
    assert a["salt"] != b["salt"]
    assert a["ciphertext"] != b["ciphertext"]
