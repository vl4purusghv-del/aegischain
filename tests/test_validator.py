"""Тесты защиты валидатора и BFT-кворума."""

from __future__ import annotations

import pytest

from chain.validator import DoubleSign, SignerGuard, StaleVote, VoteTally


def test_signer_sign_once():
    g = SignerGuard()
    calls = []
    sig = g.sign(1, 0, "A", lambda h, r, b: calls.append(b) or b"sig")
    assert sig == b"sig"
    # повтор того же — не подписываем
    assert g.sign(1, 0, "A", lambda h, r, b: b"again") is None
    assert calls == ["A"]


def test_signer_double_sign_conflict():
    g = SignerGuard()
    g.sign(1, 0, "A", lambda h, r, b: b"sig")
    with pytest.raises(DoubleSign):
        g.sign(1, 0, "B", lambda h, r, b: b"sig")


def test_signer_stale():
    g = SignerGuard()
    g.record(5, 0, "A")
    with pytest.raises(StaleVote):
        g.sign(4, 0, "A", lambda h, r, b: b"sig")


def test_signer_persists(tmp_path):
    p = tmp_path / "signer.json"
    g = SignerGuard(p)
    g.sign(3, 1, "X", lambda h, r, b: b"sig")
    g2 = SignerGuard(p)
    with pytest.raises(DoubleSign):
        g2.sign(3, 1, "Y", lambda h, r, b: b"sig")


def test_tally_quorum_three_of_four():
    t = VoteTally()
    for v in ("a", "b", "c", "d"):
        t.add_validator(v)
    assert not t.vote("a", 1, 0, "H")
    assert not t.vote("b", 1, 0, "H")
    assert t.vote("c", 1, 0, "H")
    assert t.has_quorum(1, 0, "H")


def test_tally_split_2_2_no_quorum():
    t = VoteTally()
    for v in ("a", "b", "c", "d"):
        t.add_validator(v)
    t.vote("a", 1, 0, "H1"); t.vote("b", 1, 0, "H1")
    t.vote("c", 1, 0, "H2"); t.vote("d", 1, 0, "H2")
    assert not t.has_quorum(1, 0, "H1")
    assert not t.has_quorum(1, 0, "H2")


def test_tally_recovers_after_one_vote():
    t = VoteTally()
    for v in ("a", "b", "c", "d"):
        t.add_validator(v)
    t.vote("a", 1, 0, "H1"); t.vote("b", 1, 0, "H1")
    t.vote("c", 1, 0, "H2"); t.vote("d", 1, 0, "H2")
    t.vote("c", 1, 0, "H1")  # c переключился
    assert t.has_quorum(1, 0, "H1")
    assert len(t.conflicting_finalized(1, 0)) == 1


def test_weighted_quorum():
    t = VoteTally()
    t.add_validator("a", 3)
    t.add_validator("b", 1)
    assert t.quorum() == 3  # > 2/3 от 4 = 3
    assert t.vote("a", 1, 0, "H")
