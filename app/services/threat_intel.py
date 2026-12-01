"""
AI Crypto Shield — Threat Intelligence Service
Загрузка и кеширование баз вредоносных/санкционных адресов и доменов.
Работает с локальным кешем и (опционально) удалёнными источниками.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from app.config import settings


@dataclass
class ThreatIntel:
    """Кеш threat-intelligence."""

    addresses: dict[str, dict] = field(default_factory=dict)   # addr -> {category, label, severity}
    domains: set[str] = field(default_factory=set)
    loaded_at: float = 0.0

    def classify(self, address: str, chain: str = "any") -> dict | None:
        rec = self.addresses.get(address.lower())
        if rec is None and chain != "any":
            rec = self.addresses.get(f"{chain}:{address.lower()}")
        return rec

    def is_phishing_domain(self, domain: str) -> bool:
        return domain.lower() in self.domains


class ThreatIntelService:
    """Управляет локальными базами угроз."""

    CACHE_TTL = 3600

    def __init__(self, data_dir: Path | None = None):
        self.data_dir = data_dir or settings.DATA_DIR
        self._intel = ThreatIntel()
        self._cache_file = self.data_dir / "threat_intel.json"

    # ==================== Загрузка ====================

    def load_local(self) -> ThreatIntel:
        """Загружает локальную базу (эмбеддед + файл)."""
        # Встроенные известные адреса
        embedded = {
            "0xd90e2f925da726b50c4ed8d0fb90ad053324f31b": {
                "category": "mixer", "label": "Tornado Cash", "severity": 0.5,
            },
            "0x722122df12d4e14e13ac3b6895a86e84145b6967": {
                "category": "mixer", "label": "Tornado Cash 2", "severity": 0.5,
            },
            "0x8589427373f6d84e98730d7795d8f6f8731fda16": {
                "category": "sanctioned", "label": "OFAC SDN", "severity": 0.95,
            },
            "0x1da5821544e25c636c1417ba96ade4cf6d2f9b5a": {
                "category": "sanctioned", "label": "OFAC SDN", "severity": 0.95,
            },
        }
        self._intel.addresses.update(embedded)

        if self._cache_file.exists():
            try:
                data = json.loads(self._cache_file.read_text(encoding="utf-8"))
                for addr, rec in data.get("addresses", {}).items():
                    self._intel.addresses.setdefault(addr.lower(), rec)
                self._intel.domains.update(d.lower() for d in data.get("domains", []))
            except (json.JSONDecodeError, OSError):
                pass

        self._intel.loaded_at = time.time()
        return self._intel

    async def refresh_remote(self) -> dict:
        """Опционально подтягивает удалённые списки (best-effort)."""
        updated = 0
        sources = [
            "https://raw.githubusercontent.com/ethereum-lists/evm-scam-database/main/addresses.json",
        ]
        async with httpx.AsyncClient(timeout=10) as client:
            for url in sources:
                try:
                    resp = await client.get(url)
                    if resp.status_code != 200:
                        continue
                    payload = resp.json()
                    if isinstance(payload, dict):
                        for addr, meta in payload.items():
                            if isinstance(meta, dict):
                                self._intel.addresses[addr.lower()] = {
                                    "category": meta.get("category", "scam"),
                                    "label": meta.get("label", ""),
                                    "severity": 0.7,
                                }
                                updated += 1
                except (httpx.HTTPError, json.JSONDecodeError):
                    continue

        self._persist()
        return {"updated": updated, "total_addresses": len(self._intel.addresses)}

    def add_address(self, address: str, category: str, label: str = "", severity: float = 0.8) -> None:
        self._intel.addresses[address.lower()] = {
            "category": category, "label": label, "severity": severity,
        }
        self._persist()

    def add_domain(self, domain: str) -> None:
        self._intel.domains.add(domain.lower())
        self._persist()

    def _persist(self) -> None:
        data = {
            "addresses": self._intel.addresses,
            "domains": sorted(self._intel.domains),
        }
        self._cache_file.write_text(json.dumps(data, indent=2), encoding="utf-8")

    @property
    def intel(self) -> ThreatIntel:
        if self._intel.loaded_at == 0:
            self.load_local()
        return self._intel


# Глобальный синглтон
_service: ThreatIntelService | None = None


def get_threat_intel() -> ThreatIntelService:
    global _service
    if _service is None:
        _service = ThreatIntelService()
    return _service
