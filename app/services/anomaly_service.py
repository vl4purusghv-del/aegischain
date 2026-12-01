"""AI Crypto Shield — Anomaly Service."""

from __future__ import annotations

import time

from core.anomaly_detector import AnomalyDetector, WalletTransaction
from app.schemas import AnomalyScan, AnomalyOut


class AnomalyService:
    def __init__(self):
        self.detector = AnomalyDetector()

    def scan(self, req: AnomalyScan) -> list[AnomalyOut]:
        txs = [
            WalletTransaction(
                tx_hash=t.tx_hash,
                from_address=t.from_address or req.wallet_address,
                to_address=t.to_address,
                value_eth=t.value_eth,
                gas_price_gwei=t.gas_price_gwei,
                gas_used=t.gas_used,
                timestamp=t.timestamp or time.time(),
                chain=t.chain,
                method_signature=t.method_signature,
                is_contract_interaction=t.is_contract_interaction,
            )
            for t in req.recent_transactions
        ]
        reports = self.detector.scan_wallet(req.wallet_address, txs)
        return [
            AnomalyOut(
                type=r.anomaly_type, severity=r.severity, description=r.description,
                tx_hash=r.tx_hash, value_eth=r.value_eth, recommendation=r.recommendation,
            )
            for r in reports
        ]


_service: AnomalyService | None = None


def get_anomaly_service() -> AnomalyService:
    global _service
    if _service is None:
        _service = AnomalyService()
    return _service
