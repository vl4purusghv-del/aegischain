"""Тесты BFT-симуляции: безопасность и прогресс при <1/3 Byzantine."""

from __future__ import annotations

from chain.bft_sim import (
    scenario_all_online,
    scenario_double_sign,
    scenario_one_offline,
    scenario_recover,
    scenario_split_2_2,
    run_all,
)


def test_all_online_progress():
    r = scenario_all_online()
    assert r["quorum"] is True
    assert r["conflicting"] <= 1


def test_one_offline_still_progress():
    assert scenario_one_offline()["quorum"] is True


def test_split_halts_safely():
    r = scenario_split_2_2()
    assert r["halted"] is True
    assert r["quorum_h1"] is False and r["quorum_h2"] is False


def test_recover_after_split():
    r = scenario_recover()
    assert r["quorum"] is True
    assert r["conflicting"] == 1


def test_double_sign_detected():
    assert scenario_double_sign()["detected"] is True


def test_run_all_consistent():
    out = run_all()
    assert out["all_online"]["quorum"] and out["split_2_2"]["halted"]
