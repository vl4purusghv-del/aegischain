"""Тесты P2P anti-eclipse."""

from __future__ import annotations

from chain.p2p import MAX_INBOUND, MAX_PER_SUBNET, PeerManager, subnet_of


def test_subnet_of_ip():
    assert subnet_of("http://10.1.2.3:8443") == "10.1"
    assert subnet_of("http://example.com") == "example.com"


def test_add_peer():
    m = PeerManager()
    ok, _ = m.add("http://10.0.0.1:8443", "out")
    assert ok


def test_subnet_saturation():
    m = PeerManager()
    for i in range(MAX_PER_SUBNET + 2):
        m.add(f"http://10.0.0.{i}:8443", "out")
    # из одной /16 не больше MAX_PER_SUBNET
    assert m._subnet_size("10.0") == MAX_PER_SUBNET
    assert m.outbound_count() == MAX_PER_SUBNET


def test_inbound_cap():
    m = PeerManager()
    for i in range(MAX_INBOUND + 5):
        m.add(f"http://172.{i}.0.1:8443", "in")
    assert m.inbound_count() <= MAX_INBOUND


def test_ban_after_failures():
    m = PeerManager()
    m.add("http://10.0.0.1:8443", "out")
    for _ in range(6):
        m.record_failure("http://10.0.0.1:8443")
    assert m.peers["http://10.0.0.1:8443"].banned


def test_health_requires_outbound_and_subnets():
    m = PeerManager()
    assert not m.healthy()
    for i in range(4):
        m.add(f"http://10.{i}.0.1:8443", "out")
    assert m.healthy()


def test_gossip_targets_only_live():
    m = PeerManager()
    m.add("http://10.0.0.1:8443", "out")
    m.add("http://10.1.0.1:8443", "out")
    m.ban("http://10.1.0.1:8443")
    targets = m.gossip_targets(5)
    assert all(not p.banned for p in targets)


# ==================== API ====================

async def test_network_api(auth_client):
    r = await auth_client.post("/api/v1/network/peers", json={"url": "http://10.9.0.1:8443", "direction": "out"})
    assert r.status_code == 200 and r.json()["ok"]
    r = await auth_client.get("/api/v1/network/peers")
    assert r.status_code == 200
    assert any(p["url"] == "http://10.9.0.1:8443" for p in r.json()["peers"])
