"""Тесты гибридного PQ-KEM и анти-downgrade в stealth."""

from __future__ import annotations

import os

import pytest

from chain import pq_kem
from chain.privacy import StealthKeypair, make_stealth_output, recover_stealth_tag


def test_kem_roundtrip():
    kp = pq_kem.HybridPrivateKey.generate()
    enc, ss1 = pq_kem.encapsulate(kp.public())
    assert pq_kem.decapsulate(kp, enc) == ss1


def test_kem_serialization():
    kp = pq_kem.HybridPrivateKey.generate()
    enc, ss = pq_kem.encapsulate(kp.public())
    enc2 = pq_kem.Encapsulation.from_bytes(enc.to_bytes())
    assert pq_kem.decapsulate(kp, enc2) == ss


def test_kem_downgrade_caught():
    kp = pq_kem.HybridPrivateKey.generate()
    enc, _ = pq_kem.encapsulate(kp.public())
    with pytest.raises(pq_kem.DowngradeError):
        pq_kem.decapsulate(kp, pq_kem.Encapsulation(enc.x_eph, b""))


def test_kem_wrong_x_differs():
    kp = pq_kem.HybridPrivateKey.generate()
    enc, ss = pq_kem.encapsulate(kp.public())
    bad = pq_kem.Encapsulation(os.urandom(32), enc.ct)
    assert pq_kem.decapsulate(kp, bad) != ss


def test_kem_wrong_ct_differs():
    kp = pq_kem.HybridPrivateKey.generate()
    enc, ss = pq_kem.encapsulate(kp.public())
    bad = pq_kem.Encapsulation(enc.x_eph, os.urandom(len(enc.ct)))
    assert pq_kem.decapsulate(kp, bad) != ss


def test_stealth_hybrid_roundtrip():
    r = StealthKeypair.generate()
    enc, tag = make_stealth_output(r.pub)
    assert recover_stealth_tag(r, enc) == tag


def test_stealth_downgrade_caught():
    r = StealthKeypair.generate()
    enc, _ = make_stealth_output(r.pub)
    e = pq_kem.Encapsulation.from_bytes(enc)
    with pytest.raises(pq_kem.DowngradeError):
        recover_stealth_tag(r, pq_kem.Encapsulation(e.x_eph, b"").to_bytes())


def test_scan_public_roundtrip():
    r = StealthKeypair.generate()
    pub = pq_kem.HybridPublicKey.from_bytes(bytes.fromhex(r.scan_public()))
    enc, tag = make_stealth_output(pub)
    assert recover_stealth_tag(r, enc) == tag
