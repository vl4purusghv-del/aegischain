"""Тесты ИИ-команды безопасности (autoheal) и tx-sentinel."""

from __future__ import annotations

import pytest

VULN = """
pragma solidity ^0.8.0;
contract Bank {
    mapping(address => uint) public bal;
    function deposit() public payable { bal[msg.sender] += msg.value; }
    function withdraw() public {
        uint a = bal[msg.sender];
        (bool ok, ) = msg.sender.call{value: a}("");
        require(ok);
        bal[msg.sender] = 0;
    }
    function kill() public { selfdestruct(payable(tx.origin)); }
}
"""


def test_autoheal_improves_score():
    from app.agents.security_agents import patch_team
    rep = patch_team.run(VULN)
    assert rep.after_score > rep.before_score
    assert "onlyOwner" in rep.fixed_code
    assert "nonReentrant" in rep.fixed_code
    assert "msg.sender" in rep.fixed_code


def test_autoheal_fixes_pragma():
    from app.agents.security_agents import patch_team
    rep = patch_team.run(VULN)
    assert "pragma solidity 0.8.20;" in rep.fixed_code


def test_autoheal_no_findings_clean_code():
    from app.agents.security_agents import patch_team
    clean = "pragma solidity 0.8.20;\ncontract C { function f() public pure returns(uint){return 1;} }"
    rep = patch_team.run(clean)
    assert rep.before_score >= 90


def test_tx_sentinel_bad_nonce():
    from app.agents.security_agents import tx_sentinel
    adv = tx_sentinel.inspect(mempool_nonce=5, tx_nonce=2, fee=10, expected_fee=1,
                              chain_id="aegis-mainnet-1", expected_chain="aegis-mainnet-1",
                              commitment="x")
    assert adv.severity == "critical"
    assert any("устарел" in a.lower() or "replay" in a.lower() for a in adv.actions)


def test_tx_sentinel_wrong_chain():
    from app.agents.security_agents import tx_sentinel
    adv = tx_sentinel.inspect(0, 0, 10, 1, "other", "aegis-mainnet-1", "x")
    assert adv.severity == "critical"


def test_tx_sentinel_missing_commitment():
    from app.agents.security_agents import tx_sentinel
    adv = tx_sentinel.inspect(0, 0, 10, 1, "aegis-mainnet-1", "aegis-mainnet-1", "")
    assert adv.severity in ("warn", "critical")


# ==================== API ====================

@pytest.mark.asyncio
async def test_api_autoheal(auth_client):
    r = await auth_client.post("/api/v1/agents/autoheal", json={"source_code": VULN})
    assert r.status_code == 200
    body = r.json()
    assert body["after_score"] >= body["before_score"]


@pytest.mark.asyncio
async def test_api_inspect_tx(auth_client):
    r = await auth_client.post("/api/v1/agents/inspect-tx", json={
        "sender": "aegis1" + "a" * 24, "nonce": 0, "fee": 10,
    })
    assert r.status_code == 200
    assert "actions" in r.json()
