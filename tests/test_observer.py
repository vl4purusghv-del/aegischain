"""Тесты сетевого агента-наблюдателя (без ИИ)."""

from __future__ import annotations

from app.agents.observer import (
    BURST_TX,
    MEMPOOL_CRITICAL,
    MEMPOOL_WARN,
    NetworkObserverAgent,
    THROTTLE_SECONDS,
)


def test_burst_alert():
    a = NetworkObserverAgent()
    out = []
    for _ in range(BURST_TX + 1):
        out += a.on_tx(1)
    assert any(x["level"] == "info" for x in out)


def test_mempool_congestion_warn():
    a = NetworkObserverAgent()
    a.state.last_alert_at = 0
    out = a.on_tx(MEMPOOL_WARN)
    assert any(x["level"] == "warn" for x in out)


def test_mempool_critical_throttles():
    a = NetworkObserverAgent()
    a.state.last_alert_at = 0
    out = a.on_tx(MEMPOOL_CRITICAL)
    assert a.throttled()
    assert 0 < a.throttle_left() <= THROTTLE_SECONDS
    assert any(x["level"] == "critical" for x in out)


def test_large_block_alert():
    a = NetworkObserverAgent()
    out = a.on_block(900)
    assert any("Large block" in x["title"] for x in out)


def test_high_invalid_ratio():
    a = NetworkObserverAgent()
    out = a.on_block(10, failed_ratio=0.8)
    assert any("invalid" in x["title"].lower() for x in out)


def test_status_fields():
    a = NetworkObserverAgent()
    s = a.status()
    assert "throttled" in s and "alerts_emitted" in s


async def test_observer_endpoint(auth_client):
    r = await auth_client.get("/api/v1/network/observer")
    assert r.status_code == 200
    assert "throttled" in r.json()
