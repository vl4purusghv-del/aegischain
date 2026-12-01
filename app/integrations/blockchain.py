"""
AI Crypto Shield — Blockchain RPC / Explorer integration.
Обогащение оценок реальными ончейн-данными ( Etherscan / Alchemy ).
Все вызовы best-effort: при отсутствии ключей возвращаются нейтральные данные.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from app.config import settings


@dataclass
class AddressInfo:
    address: str
    balance_wei: int = 0
    tx_count: int = 0
    first_seen: float | None = None
    is_contract: bool = False
    age_hours: float | None = None


class ExplorerClient:
    """Клиент Etherscan-совместимых API."""

    BASE = "https://api.etherscan.io/api"

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or settings.ETHERSCAN_API_KEY

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    @retry(stop=stop_after_attempt(2), wait=wait_exponential(multiplier=0.3, max=2))
    async def _get(self, params: dict) -> dict:
        params = {**params, "apikey": self.api_key}
        async with httpx.AsyncClient(timeout=8) as client:
            resp = await client.get(self.BASE, params=params)
            resp.raise_for_status()
            return resp.json()

    async def address_info(self, address: str) -> AddressInfo:
        info = AddressInfo(address=address)
        if not self.enabled:
            return info

        try:
            bal = await self._get({
                "module": "account", "action": "balance",
                "address": address, "tag": "latest",
            })
            info.balance_wei = int(bal.get("result", 0))

            txs = await self._get({
                "module": "account", "action": "txlist",
                "address": address, "startblock": 0, "endblock": 99999999,
                "sort": "asc", "page": 1, "offset": 100,
            })
            tx_list = txs.get("result", [])
            if isinstance(tx_list, list) and tx_list:
                info.tx_count = len(tx_list)
                first_ts = int(tx_list[0].get("timeStamp", 0))
                if first_ts:
                    info.first_seen = float(first_ts)
                    info.age_hours = (time.time() - first_ts) / 3600

            code = await self._get({
                "module": "proxy", "action": "eth_getCode",
                "address": address, "tag": "latest",
            })
            result = code.get("result", "0x")
            info.is_contract = bool(result and result != "0x")
        except (httpx.HTTPError, ValueError, KeyError):
            pass

        return info


class TenderlyClient:
    """Симуляция транзакций через Tenderly (если настроено)."""

    def __init__(self):
        self.key = settings.TENDERLY_API_KEY
        self.account = settings.TENDERLY_ACCOUNT
        self.project = settings.TENDERLY_PROJECT

    @property
    def enabled(self) -> bool:
        return bool(self.key and self.account and self.project)

    async def simulate(self, from_addr: str, to_addr: str, value_wei: int, data: str = "") -> dict:
        if not self.enabled:
            return {"enabled": False, "diverged": False, "reverted": False}

        url = f"https://api.tenderly.co/api/v1/account/{self.account}/project/{self.project}/simulate"
        payload = {
            "network_id": "1",
            "from": from_addr,
            "to": to_addr,
            "input": data or "0x",
            "value": str(value_wei),
            "save": False,
        }
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(
                    url, json=payload,
                    headers={"X-Access-Key": self.key},
                )
                resp.raise_for_status()
                sim = resp.json()
            tx = sim.get("transaction", {})
            status = tx.get("status")
            return {
                "enabled": True,
                "reverted": status is False,
                "diverged": bool(tx.get("error_message")),
                "gas_used": tx.get("gas_used"),
            }
        except (httpx.HTTPError, ValueError):
            return {"enabled": False, "diverged": False, "reverted": False}


explorer_client = ExplorerClient()
tenderly_client = TenderlyClient()
