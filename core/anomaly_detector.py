"""
AI Crypto Shield — Wallet Anomaly Detector
Выявляет аномалии в поведении кошелька: необычные паттерны транзакций,
отклонения от исторического профиля, атаки на кошелёк.
"""

from __future__ import annotations

import json
import math
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

import numpy as np

from config import (
    ANOMALY_LOOKBACK_HOURS,
    ANOMALY_ZSCORE_THRESHOLD,
    ANOMALY_MIN_TX_FOR_PROFILE,
    DATA_DIR,
)


@dataclass
class WalletTransaction:
    """Запись о транзакции кошелька"""
    tx_hash: str
    from_address: str
    to_address: str
    value_eth: float
    gas_price_gwei: float
    gas_used: int
    timestamp: float
    chain: str = "ethereum"
    method_signature: str = ""       # Первые 4 байта input data
    is_contract_interaction: bool = False
    value_usd: float = 0.0


@dataclass
class WalletProfile:
    """Исторический профиль активности кошелька"""
    address: str
    first_tx_time: float
    last_tx_time: float
    total_tx_count: int = 0
    total_volume_eth: float = 0.0

    # Статистики
    mean_value_eth: float = 0.0
    std_value_eth: float = 0.0
    median_value_eth: float = 0.0

    mean_gas_price: float = 0.0
    std_gas_price: float = 0.0

    mean_interval_hours: float = 0.0
    std_interval_hours: float = 0.0

    # Временные паттерны
    hour_distribution: dict[int, int] = field(default_factory=lambda: defaultdict(int))
    day_distribution: dict[int, int] = field(default_factory=lambda: defaultdict(int))

    # Адресная книга
    known_addresses: set[str] = field(default_factory=set)
    interaction_counts: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    # Контрактные взаимодействия
    known_contracts: set[str] = field(default_factory=set)
    contract_interaction_ratio: float = 0.0

    # Риск-метрики
    risk_score: float = 0.0
    anomalies_detected: int = 0
    last_anomaly_time: float = 0.0


@dataclass
class AnomalyReport:
    """Отчёт об аномалии"""
    wallet_address: str
    anomaly_type: str
    severity: float          # 0.0 - 1.0
    description: str
    tx_hash: str
    value_eth: float
    detected_at: float = field(default_factory=time.time)
    recommendation: str = ""


class AnomalyDetector:
    """
    Детектор аномалий в активности кошелька.
    
    Отслеживает:
    1. Резкие изменения объёмов транзакций
    2. Новые адреса получателей (особенно подозрительные)
    3. Необычное время активности
    4. Изменения в газовых паттернах (спешка = атака)
    5. Нехарактерные контрактные взаимодействия
    6. Последовательности «опустошения» кошелька
    """

    def __init__(self, data_dir: Path | None = None):
        self.data_dir = data_dir or (DATA_DIR / "wallet_profiles")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._transaction_store: dict[str, list[WalletTransaction]] = defaultdict(list)

    # ==================== ПОСТРОЕНИЕ ПРОФИЛЯ ====================

    def build_profile(self, address: str, transactions: list[WalletTransaction]) -> WalletProfile:
        """Строит профиль кошелька на основе истории транзакций"""
        if not transactions:
            raise ValueError("Нет транзакций для построения профиля")

        sorted_tx = sorted(transactions, key=lambda t: t.timestamp)
        values = [t.value_eth for t in sorted_tx]
        gas_prices = [t.gas_price_gwei for t in sorted_tx]

        # Интервалы между транзакциями в часах
        intervals = [
            (sorted_tx[i].timestamp - sorted_tx[i - 1].timestamp) / 3600
            for i in range(1, len(sorted_tx))
        ]

        profile = WalletProfile(
            address=address.lower(),
            first_tx_time=sorted_tx[0].timestamp,
            last_tx_time=sorted_tx[-1].timestamp,
            total_tx_count=len(sorted_tx),
            total_volume_eth=sum(values),
            mean_value_eth=float(np.mean(values)),
            std_value_eth=float(np.std(values)),
            median_value_eth=float(np.median(values)),
            mean_gas_price=float(np.mean(gas_prices)),
            std_gas_price=float(np.std(gas_prices)),
            mean_interval_hours=float(np.mean(intervals)) if intervals else 0,
            std_interval_hours=float(np.std(intervals)) if intervals else 0,
        )

        # Распределение по часам
        for tx in sorted_tx:
            dt = datetime.fromtimestamp(tx.timestamp, tz=timezone.utc)
            profile.hour_distribution[dt.hour] += 1
            profile.day_distribution[dt.weekday()] += 1

        # Адресная книга
        for tx in sorted_tx:
            profile.known_addresses.add(tx.to_address.lower())
            profile.interaction_counts[tx.to_address.lower()] += 1
            if tx.is_contract_interaction:
                profile.known_contracts.add(tx.to_address.lower())

        profile.contract_interaction_ratio = (
            len(profile.known_contracts) / max(len(profile.known_addresses), 1)
        )

        self._save_profile(profile)
        return profile

    # ==================== ДЕТЕКЦИЯ АНОМАЛИЙ ====================

    def analyze_transaction(
        self,
        tx: WalletTransaction,
        profile: WalletProfile | None = None,
    ) -> AnomalyReport | None:
        """
        Анализирует одну транзакцию на аномальность.
        Возвращает AnomalyReport если обнаружена аномалия, иначе None.
        """
        if profile is None:
            profile = self.load_profile(tx.from_address)

        if profile is None or profile.total_tx_count < ANOMALY_MIN_TX_FOR_PROFILE:
            # Недостаточно данных — проверяем только очевидные аномалии
            return self._check_obvious_anomalies(tx)

        anomalies = []

        # 1. Аномальный объём
        anomaly = self._check_value_anomaly(tx, profile)
        if anomaly:
            anomalies.append(anomaly)

        # 2. Новый получатель
        anomaly = self._check_new_recipient(tx, profile)
        if anomaly:
            anomalies.append(anomaly)

        # 3. Необычное время
        anomaly = self._check_time_anomaly(tx, profile)
        if anomaly:
            anomalies.append(anomaly)

        # 4. Аномальный газ (спешка)
        anomaly = self._check_gas_anomaly(tx, profile)
        if anomaly:
            anomalies.append(anomaly)

        # 5. Паттерн опустошения
        anomaly = self._check_drain_pattern(tx, profile)
        if anomaly:
            anomalies.append(anomaly)

        # Возвращаем самую серьёзную аномалию
        if anomalies:
            return max(anomalies, key=lambda a: a.severity)

        return None

    def _check_value_anomaly(self, tx: WalletTransaction, p: WalletProfile) -> AnomalyReport | None:
        """Проверяет, является ли сумма аномальной"""
        if p.std_value_eth < 1e-9:
            return None

        z_score = (tx.value_eth - p.mean_value_eth) / p.std_value_eth
        if abs(z_score) > ANOMALY_ZSCORE_THRESHOLD:
            severity = min(abs(z_score) / 10.0, 1.0)
            direction = "превышает" if z_score > 0 else "ниже"
            return AnomalyReport(
                wallet_address=tx.from_address,
                anomaly_type="value_outlier",
                severity=severity,
                description=(
                    f"Аномальная сумма: {tx.value_eth:.4f} ETH "
                    f"({direction} среднюю {p.mean_value_eth:.4f} ETH "
                    f"на {abs(z_score):.1f}σ)"
                ),
                tx_hash=tx.tx_hash,
                value_eth=tx.value_eth,
                recommendation="Проверьте получателя. Если не ожидали крупную транзакцию — ОТМЕНИТЬ.",
            )

    def _check_new_recipient(self, tx: WalletTransaction, p: WalletProfile) -> AnomalyReport | None:
        """Новый адрес получателя + крупная сумма = подозрительно"""
        to_lower = tx.to_address.lower()
        if to_lower not in p.known_addresses:
            severity = 0.3
            # Если при этом крупная сумма — повышаем
            if tx.value_eth > p.mean_value_eth * 2:
                severity = 0.55
            if tx.value_eth > p.mean_value_eth * 5:
                severity = 0.75
            # Если это контракт — чуть менее подозрительно
            if tx.is_contract_interaction:
                severity *= 0.7

            return AnomalyReport(
                wallet_address=tx.from_address,
                anomaly_type="new_recipient",
                severity=severity,
                description=(
                    f"Перевод на новый адрес: {to_lower[:10]}... "
                    f"({tx.value_eth:.4f} ETH). Ранее не взаимодействовали."
                ),
                tx_hash=tx.tx_hash,
                value_eth=tx.value_eth,
                recommendation="Новый адрес получателя. Перепроверьте вручную перед подтверждением.",
            )

    def _check_time_anomaly(self, tx: TransactionContext | WalletTransaction, p: WalletProfile) -> AnomalyReport | None:
        """Необычное время для транзакции"""
        dt = datetime.fromtimestamp(tx.timestamp, tz=timezone.utc)
        hour = dt.hour
        total = sum(p.hour_distribution.values())
        if total == 0:
            return None

        hour_ratio = p.hour_distribution.get(hour, 0) / total

        # Часы, когда обычно НЕТ активности
        if hour_ratio == 0 and tx.value_eth > 0.1:
            return AnomalyReport(
                wallet_address=tx.from_address,
                anomaly_type="unusual_time",
                severity=0.4,
                description=(
                    f"Транзакция в {hour}:00 UTC — "
                    f"владелец никогда не совершал операции в это время."
                ),
                tx_hash=tx.tx_hash,
                value_eth=tx.value_eth,
                recommendation="Необычное время. Убедитесь, что это не бот и не злоумышленник.",
            )

    def _check_gas_anomaly(self, tx: WalletTransaction, p: WalletProfile) -> AnomalyReport | None:
        """Аномально высокий газ (спешка при атаке)"""
        if p.std_gas_price < 0.1:
            return None

        z_score = (tx.gas_price_gwei - p.mean_gas_price) / p.std_gas_price
        if z_score > ANOMALY_ZSCORE_THRESHOLD:
            severity = min(z_score / 5.0, 0.8)
            return AnomalyReport(
                wallet_address=tx.from_address,
                anomaly_type="high_gas_rush",
                severity=severity,
                description=(
                    f"Аномально высокий газ: {tx.gas_price_gwei:.0f} Gwei "
                    f"(+{z_score:.1f}σ от средней {p.mean_gas_price:.0f}). "
                    f"Возможна попытка опередить отмену транзакции."
                ),
                tx_hash=tx.tx_hash,
                value_eth=tx.value_eth,
                recommendation="Спешка с газом — признак атаки. Рекомендуется блокировка.",
            )

    def _check_drain_pattern(self, tx: WalletTransaction, p: WalletProfile) -> AnomalyReport | None:
        """Проверка: пытаются ли опустошить кошелёк"""
        recent_txs = self._transaction_store.get(tx.from_address.lower(), [])
        recent_txs = [t for t in recent_txs if t.timestamp > time.time() - 3600]  # За час

        if len(recent_txs) >= 2 and tx.value_eth > p.mean_value_eth * 3:
            total_recent = sum(t.value_eth for t in recent_txs) + tx.value_eth
            return AnomalyReport(
                wallet_address=tx.from_address,
                anomaly_type="drain_attempt",
                severity=0.85,
                description=(
                    f"Обнаружен паттерн опустошения: {len(recent_txs) + 1} "
                    f"крупных транзакций за час на сумму {total_recent:.4f} ETH."
                ),
                tx_hash=tx.tx_hash,
                value_eth=tx.value_eth,
                recommendation="КРИТИЧЕСКИЙ! Немедленная блокировка всех исходящих транзакций.",
            )

    def _check_obvious_anomalies(self, tx: WalletTransaction) -> AnomalyReport | None:
        """Проверка очевидных аномалий без исторического профиля"""
        # Максимально возможная сумма (> 1000 ETH обычно подозрительно)
        if tx.value_eth > 1000:
            return AnomalyReport(
                wallet_address=tx.from_address,
                anomaly_type="extreme_value",
                severity=0.7,
                description=f"Экстремально крупная сумма: {tx.value_eth:.2f} ETH",
                tx_hash=tx.tx_hash,
                value_eth=tx.value_eth,
                recommendation="Сумма превышает 1000 ETH. Требуется ручное подтверждение.",
            )

    # ==================== МАССОВЫЙ АНАЛИЗ ====================

    def scan_wallet(
        self,
        address: str,
        recent_transactions: list[WalletTransaction],
    ) -> list[AnomalyReport]:
        """Полное сканирование кошелька на аномалии"""
        profile = self.load_profile(address)
        reports = []

        for tx in recent_transactions:
            report = self.analyze_transaction(tx, profile)
            if report:
                reports.append(report)

        # Сохраняем для будущего анализа drain-паттернов
        self._transaction_store[address.lower()].extend(recent_transactions)
        # Оставляем только транзакции за последние 24 часа
        cutoff = time.time() - 86400
        self._transaction_store[address.lower()] = [
            t for t in self._transaction_store[address.lower()]
            if t.timestamp > cutoff
        ]

        return reports

    # ==================== ХРАНЕНИЕ ====================

    def _profile_path(self, address: str) -> Path:
        return self.data_dir / f"wallet_{address.lower()}.json"

    def _save_profile(self, profile: WalletProfile):
        data = {
            "address": profile.address,
            "first_tx_time": profile.first_tx_time,
            "last_tx_time": profile.last_tx_time,
            "total_tx_count": profile.total_tx_count,
            "total_volume_eth": profile.total_volume_eth,
            "mean_value_eth": profile.mean_value_eth,
            "std_value_eth": profile.std_value_eth,
            "median_value_eth": profile.median_value_eth,
            "mean_gas_price": profile.mean_gas_price,
            "std_gas_price": profile.std_gas_price,
            "mean_interval_hours": profile.mean_interval_hours,
            "std_interval_hours": profile.std_interval_hours,
            "hour_distribution": dict(profile.hour_distribution),
            "day_distribution": dict(profile.day_distribution),
            "known_addresses": list(profile.known_addresses),
            "known_contracts": list(profile.known_contracts),
            "contract_interaction_ratio": profile.contract_interaction_ratio,
        }
        with open(self._profile_path(profile.address), "w") as f:
            json.dump(data, f, indent=2)

    def load_profile(self, address: str) -> WalletProfile | None:
        path = self._profile_path(address)
        if not path.exists():
            return None

        with open(path) as f:
            data = json.load(f)

        return WalletProfile(
            address=data["address"],
            first_tx_time=data["first_tx_time"],
            last_tx_time=data["last_tx_time"],
            total_tx_count=data["total_tx_count"],
            total_volume_eth=data["total_volume_eth"],
            mean_value_eth=data["mean_value_eth"],
            std_value_eth=data["std_value_eth"],
            median_value_eth=data["median_value_eth"],
            mean_gas_price=data["mean_gas_price"],
            std_gas_price=data["std_gas_price"],
            mean_interval_hours=data["mean_interval_hours"],
            std_interval_hours=data["std_interval_hours"],
            hour_distribution=defaultdict(int, data["hour_distribution"]),
            day_distribution=defaultdict(int, data["day_distribution"]),
            known_addresses=set(data["known_addresses"]),
            known_contracts=set(data["known_contracts"]),
            contract_interaction_ratio=data["contract_interaction_ratio"],
        )
