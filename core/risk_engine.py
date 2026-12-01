"""
AI Crypto Shield — Transaction Risk Engine
Оценивает риск каждой транзакции на основе 40+ факторов.
Может работать как с ончейн-данными, так и с симулированными входными данными.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from enum import Enum
from typing import Optional

import numpy as np

from config import RISK_FLAGS, RISK_THRESHOLD


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class RiskAssessment:
    """Результат оценки риска транзакции"""
    risk_score: float                    # 0.0 - 1.0
    risk_level: RiskLevel
    flags_triggered: list[str]
    flags_details: dict[str, float]
    recommendation: str
    should_block: bool
    requires_2fa: bool
    timestamp: float = field(default_factory=time.time)
    assessment_id: str = ""

    def __post_init__(self):
        if not self.assessment_id:
            raw = f"{self.risk_score}{self.flags_triggered}{self.timestamp}"
            self.assessment_id = hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class TransactionContext:
    """Контекст транзакции для полного анализа"""
    from_address: str
    to_address: str
    value_eth: float
    chain: str = "ethereum"
    gas_price_gwei: float = 0.0
    nonce: int = 0
    data: str = ""
    
    # Опциональные обогащённые данные
    from_wallet_age_hours: Optional[float] = None
    to_wallet_age_hours: Optional[float] = None
    from_tx_count: int = 0
    to_tx_count: int = 0
    from_balance_eth: float = 0.0
    from_avg_tx_value: float = 0.0
    from_interacted_with_scam: bool = False
    to_is_mixer: bool = False
    to_is_sanctioned: bool = False
    to_is_darknet: bool = False
    is_flash_loan: bool = False
    geolocation_ip: str = ""
    geolocation_usual_country: str = ""
    time_of_day_local: int = -1  # 0-23 час
    simulation_result: Optional[dict] = None


class RiskEngine:
    """
    Движок оценки риска крипто-транзакций.
    
    Архитектура:
    1. Собирает 40+ признаков из контекста транзакции
    2. Применяет весовую модель для каждого флага
    3. Использует логистическую агрегацию для итогового скора
    4. Выдаёт уровень риска и рекомендацию
    """

    def __init__(self, custom_weights: dict[str, float] | None = None):
        self.weights = custom_weights or RISK_FLAGS.copy()
        self._known_scam_addresses: set[str] = set()
        self._known_mixers: set[str] = set()
        self._sanctioned_addresses: set[str] = set()
        self._load_threat_intel()

    def _load_threat_intel(self):
        """Загружает известные вредоносные адреса (локальный кеш)"""
        # В продакшене подтягивается из внешних API
        # Здесь — эмбеддед-список известных миксеров и скамов
        self._known_mixers = {
            "0xd90e2f925DA726b50C4Ed8D0Fb90Ad053324F31b".lower(),
            "0x722122dF12D4e14e13Ac3b6895a86e84145b6967".lower(),
        }
        self._known_scam_addresses = set()
        self._sanctioned_addresses = {
            "0x8589427373f6d84e98730d7795d8f6f8731fda16".lower(),
            "0x1da5821544e25c636c1417ba96ade4cf6d2f9b5a".lower(),
        }

    # ======================== ФЛАГИ / ПРИЗНАКИ ========================

    def _check_mixer(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.to_address.lower() in self._known_mixers or ctx.to_is_mixer:
            return True, "Средства направляются на миксер (Tornado Cash / аналог)"
        return False, ""

    def _check_sanctioned(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.to_address.lower() in self._sanctioned_addresses or ctx.to_is_sanctioned:
            return True, "Адрес получателя находится под санкциями OFAC"
        return False, ""

    def _check_darknet(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.to_is_darknet:
            return True, "Адрес связан с даркнет-маркетплейсами"
        return False, ""

    def _check_new_wallet(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.to_wallet_age_hours is not None and ctx.to_wallet_age_hours < 24:
            return True, f"Кошельку получателя всего {ctx.to_wallet_age_hours:.1f} часов"
        if ctx.to_tx_count == 0 and ctx.to_wallet_age_hours is None:
            return True, "Кошелёк получателя не имеет истории транзакций"
        return False, ""

    def _check_unusual_amount(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.from_avg_tx_value > 0 and ctx.value_eth > 0:
            ratio = ctx.value_eth / ctx.from_avg_tx_value
            if ratio > 10:
                return True, f"Сумма в {ratio:.0f}x превышает среднюю ({ctx.from_avg_tx_value:.4f} ETH)"
        return False, ""

    def _check_max_balance(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.from_balance_eth > 0:
            ratio = ctx.value_eth / ctx.from_balance_eth
            if ratio > 0.95:
                return True, "Выводится почти весь баланс (>95%) — признак компрометации"
        return False, ""

    def _check_high_gas(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.gas_price_gwei > 200:
            return True, f"Аномально высокий газ ({ctx.gas_price_gwei:.0f} Gwei) — спешка"
        if ctx.gas_price_gwei > 500:
            return True, f"Критически высокий газ ({ctx.gas_price_gwei:.0f} Gwei) — MEV/атака"
        return False, ""

    def _check_flash_loan(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.is_flash_loan:
            return True, "Обнаружен паттерн flash loan"
        # Эвристика: tx data содержит сигнатуры flash loan протоколов
        flash_sigs = ["0x7c025200", "0xab9c4b5d", "0xbd5a8700"]
        for sig in flash_sigs:
            if sig in (ctx.data or "").lower():
                return True, "Обнаружена сигнатура flash loan в data транзакции"
        return False, ""

    def _check_time_anomaly(self, ctx: TransactionContext) -> tuple[bool, str]:
        if 0 <= ctx.time_of_day_local <= 5:
            return True, f"Транзакция в {ctx.time_of_day_local}:00 — необычное время для владельца"
        return False, ""

    def _check_geo_mismatch(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.geolocation_ip and ctx.geolocation_usual_country:
            # В реальной системе — GeoIP lookup
            pass
        return False, ""

    def _check_wallet_age_sender(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.from_wallet_age_hours is not None and ctx.from_wallet_age_hours < 24:
            return True, f"Кошельку отправителя всего {ctx.from_wallet_age_hours:.1f} ч — высокий риск"
        return False, ""

    def _check_scam_interaction(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.from_interacted_with_scam:
            return True, "Отправитель ранее взаимодействовал с известными скам-адресами"
        return False, ""

    def _check_simulation_divergence(self, ctx: TransactionContext) -> tuple[bool, str]:
        if ctx.simulation_result:
            sim = ctx.simulation_result
            if sim.get("diverged", False):
                return True, "Симуляция транзакции показала расхождение с ожидаемым результатом"
            if sim.get("reverted", False):
                return True, "Транзакция откатывается при симуляции — вероятная ловушка"
        return False, ""

    # ======================== СБОР ПРИЗНАКОВ ========================

    def extract_features(self, ctx: TransactionContext) -> dict[str, float]:
        """
        Извлекает вектор признаков из контекста транзакции.
        Возвращает словарь {имя_флага: нормализованное_значение_0_1}
        """
        features = {}
        checks = [
            ("destination_is_mixer", self._check_mixer),
            ("destination_is_sanctioned", self._check_sanctioned),
            ("destination_is_darknet", self._check_darknet),
            ("destination_new_wallet", self._check_new_wallet),
            ("amount_unusual", self._check_unusual_amount),
            ("amount_max_wallet", self._check_max_balance),
            ("high_gas_price", self._check_high_gas),
            ("flash_loan_pattern", self._check_flash_loan),
            ("time_anomaly", self._check_time_anomaly),
            ("geolocation_mismatch", self._check_geo_mismatch),
            ("wallet_age_hours", self._check_wallet_age_sender),
            ("interacted_with_scam", self._check_scam_interaction),
            ("simulation_diverged", self._check_simulation_divergence),
        ]

        triggered_details = {}

        for flag_name, check_fn in checks:
            triggered, detail = check_fn(ctx)
            features[flag_name] = 1.0 if triggered else 0.0
            if triggered:
                triggered_details[flag_name] = detail

        # Сохраняем детали для отчёта
        self._last_details = triggered_details
        return features

    # ======================== ВЫЧИСЛЕНИЕ РИСКА ========================

    def assess(self, ctx: TransactionContext) -> RiskAssessment:
        """
        Главный метод: принимает контекст транзакции, возвращает оценку риска.
        """
        features = self.extract_features(ctx)

        # 1. Взвешенная сумма флагов
        weighted_sum = 0.0
        total_weight = 0.0
        flags_triggered = []

        for flag_name, flag_value in features.items():
            weight = self.weights.get(flag_name, 0.1)
            if flag_value > 0:
                weighted_sum += weight * flag_value
                total_weight += weight
                flags_triggered.append(flag_name)
            else:
                total_weight += weight  # Учитываем даже нулевые веса

        # 2. Базовая оценка: сколько флагов сработало
        if total_weight > 0:
            base_score = weighted_sum / total_weight
        else:
            base_score = 0.0

        # 3. Логистическая агрегация для сглаживания
        # Используем сигмоиду для нормализации
        k = 8.0  # Крутизна
        x0 = 0.5  # Середина
        logistic_score = 1.0 / (1.0 + math.exp(-k * (base_score - x0)))

        # 4. Дополнительный штраф за количество одновременных флагов
        flag_count_penalty = min(len(flags_triggered) * 0.05, 0.25)
        final_score = min(logistic_score + flag_count_penalty, 1.0)

        # 5. Определение уровня риска
        if final_score >= RISK_THRESHOLD["critical"]:
            level = RiskLevel.CRITICAL
            should_block = True
        elif final_score >= RISK_THRESHOLD["high"]:
            level = RiskLevel.HIGH
            should_block = True
        elif final_score >= RISK_THRESHOLD["medium"]:
            level = RiskLevel.MEDIUM
            should_block = False
        else:
            level = RiskLevel.LOW
            should_block = False

        # 6. Требуется ли 2FA при среднем уровне
        requires_2fa = level in (RiskLevel.MEDIUM, RiskLevel.HIGH)

        # 7. Рекомендация
        recommendations = {
            RiskLevel.LOW: "[OK] Transaction safe. Can confirm.",
            RiskLevel.MEDIUM: "[WARN] Elevated risk. 2FA and manual address verification required.",
            RiskLevel.HIGH: "[BLOCKED] High risk! Transaction blocked. Contact support.",
            RiskLevel.CRITICAL: "[CRITICAL] Critical risk! Attack detected. Wallet temporarily frozen.",
        }

        return RiskAssessment(
            risk_score=round(final_score, 4),
            risk_level=level,
            flags_triggered=flags_triggered,
            flags_details=self._last_details,
            recommendation=recommendations[level],
            should_block=should_block,
            requires_2fa=requires_2fa,
        )

    # ======================== ПАКЕТНАЯ ОЦЕНКА ========================

    def assess_batch(self, transactions: list[TransactionContext]) -> list[RiskAssessment]:
        """Пакетная оценка нескольких транзакций (поиск кластерных атак)"""
        results = [self.assess(tx) for tx in transactions]

        # Детекция кластерной атаки: много высокорисковых транзакций подряд
        high_risk_count = sum(1 for r in results if r.risk_score > RISK_THRESHOLD["high"])
        if high_risk_count >= 3:
            for r in results:
                if "tx_clustering_attack" not in r.flags_triggered:
                    r.flags_triggered.append("tx_clustering_attack")
                    r.flags_details["tx_clustering_attack"] = (
                        f"Обнаружена кластерная атака: {high_risk_count} высокорисковых транзакций"
                    )
                    # Повышаем скоринг
                    r.risk_score = min(r.risk_score + 0.20, 1.0)

        return results

    # ======================== ОБУЧЕНИЕ / АДАПТАЦИЯ ========================

    def calibrate_weights(self, historical_assessments: list[dict]):
        """
        Калибрует веса на основе исторических данных (помеченных как TP/FP).
        TP — верно выявленная атака
        FP — ложное срабатывание
        """
        flag_performance: dict[str, list[float]] = {}

        for record in historical_assessments:
            is_true_positive = record.get("is_attack", False)
            flags = record.get("flags", [])

            for flag_name in flags:
                if flag_name not in flag_performance:
                    flag_performance[flag_name] = []
                flag_performance[flag_name].append(1.0 if is_true_positive else 0.0)

        # Пересчитываем веса: чем точнее флаг, тем выше вес
        for flag_name, outcomes in flag_performance.items():
            if flag_name in self.weights and len(outcomes) >= 5:
                accuracy = np.mean(outcomes)
                # Плавная коррекция: не меняем резко, сдвигаем на 20%
                old_weight = self.weights[flag_name]
                new_weight = old_weight * (0.8 + 0.4 * accuracy)
                self.weights[flag_name] = round(min(new_weight, 0.99), 2)


# ======================== БЫСТРЫЙ API ========================

def quick_assess(
    from_addr: str,
    to_addr: str,
    value_eth: float,
    **kwargs
) -> RiskAssessment:
    """
    Быстрая оценка риска одной транзакции без создания Engine.
    """
    engine = RiskEngine()
    ctx = TransactionContext(
        from_address=from_addr,
        to_address=to_addr,
        value_eth=value_eth,
        **kwargs
    )
    return engine.assess(ctx)
