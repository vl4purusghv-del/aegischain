"""Все атаки из лаборатории должны отражаться."""

from __future__ import annotations

import pytest

from chain.attack_lab import ATTACKS, run_lab


@pytest.mark.parametrize("name,fn", ATTACKS, ids=[a[0] for a in ATTACKS])
def test_attack_defended(name, fn):
    defended, detail = fn()
    assert defended, f"{name}: {detail}"


def test_lab_summary_all_defended():
    res = run_lab()
    vuln = [r["attack"] for r in res if not r["defended"]]
    assert not vuln, f"не отражены: {vuln}"
