"""Unit-тесты security-примитивов."""

from __future__ import annotations

import pytest
from jose import JWTError

from app import security


def test_password_hash_roundtrip():
    h = security.hash_password("Secret12345")
    assert h != "Secret12345"
    assert security.verify_password("Secret12345", h)
    assert not security.verify_password("Wrong12345", h)


def test_access_token_roundtrip():
    tok = security.create_access_token("42", role="admin")
    claims = security.decode_token(tok, "access")
    assert claims["sub"] == "42"
    assert claims["role"] == "admin"


def test_token_type_mismatch():
    tok = security.create_access_token("1")
    with pytest.raises(JWTError):
        security.decode_token(tok, "refresh")


def test_api_key_generation():
    full, prefix, hashed = security.generate_api_key()
    assert full.startswith(security.API_KEY_PREFIX)
    assert full.startswith(prefix)
    assert security.hash_api_key(full) == hashed


def test_safe_compare():
    assert security.safe_compare("abc", "abc")
    assert not security.safe_compare("abc", "abd")
