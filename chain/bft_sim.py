"""
AegisChain — детерминированная BFT-симуляция devnet (4 равных валидатора).

Сценарии: все онлайн; один офлайн; разделение 2+2 (безопасная остановка);
восстановление после возврата голоса; двойное подписание.
Это unit-симуляция, НЕ доказательство корректности консенсуса.
"""

from __future__ import annotations

from chain.validator import VoteTally

H1 = "a" * 64
H2 = "b" * 64


def make_tally(n: int = 4) -> tuple[VoteTally, list[str]]:
    t = VoteTally()
    vids = [f"validator-{i}" for i in range(n)]
    for v in vids:
        t.add_validator(v)
    return t, vids


def scenario_all_online() -> dict:
    t, v = make_tally()
    for x in v:
        quorum = t.vote(x, 1, 0, H1)
    return {"quorum": t.has_quorum(1, 0, H1), "conflicting": len(t.conflicting_finalized(1, 0))}


def scenario_one_offline() -> dict:
    t, v = make_tally()
    for x in v[:3]:  # четвёртый офлайн
        t.vote(x, 1, 0, H1)
    return {"quorum": t.has_quorum(1, 0, H1)}


def scenario_split_2_2() -> dict:
    t, v = make_tally()
    for x in v[:2]:
        t.vote(x, 1, 0, H1)
    for x in v[2:]:
        t.vote(x, 1, 0, H2)
    return {
        "quorum_h1": t.has_quorum(1, 0, H1),
        "quorum_h2": t.has_quorum(1, 0, H2),
        "halted": not (t.has_quorum(1, 0, H1) or t.has_quorum(1, 0, H2)),
    }


def scenario_recover() -> dict:
    t, v = make_tally()
    for x in v[:2]:
        t.vote(x, 1, 0, H1)
    for x in v[2:]:
        t.vote(x, 1, 0, H2)
    t.vote(v[2], 1, 0, H1)  # один вернулся к H1
    return {"quorum": t.has_quorum(1, 0, H1), "conflicting": len(t.conflicting_finalized(1, 0))}


def scenario_double_sign() -> dict:
    from chain.validator import DoubleSign, SignerGuard
    g = SignerGuard()
    g.sign(1, 0, H1, lambda h, r, b: b"sig")
    conflicted = False
    try:
        g.sign(1, 0, H2, lambda h, r, b: b"sig")
    except DoubleSign:
        conflicted = True
    return {"detected": conflicted}


SCENARIOS = {
    "all_online": scenario_all_online,
    "one_offline": scenario_one_offline,
    "split_2_2": scenario_split_2_2,
    "recover": scenario_recover,
    "double_sign": scenario_double_sign,
}


def run_all() -> dict[str, dict]:
    return {name: fn() for name, fn in SCENARIOS.items()}
