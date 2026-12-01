"""
ML Transaction Classifier & Pattern Recognizer
Обучаемые ML-модели для классификации транзакций и распознавания атак.
"""

from __future__ import annotations

import json
import math
import random
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import numpy as np

from config import MODELS_DIR, DATA_DIR


# ==================== Feature Engineering ====================

@dataclass
class TxFeatureVector:
    """Вектор признаков транзакции для ML"""
    # Нормализованные числовые признаки (27 признаков)
    value_log: float = 0.0              # log10(value + 1)
    gas_price_zscore: float = 0.0
    gas_limit_ratio: float = 0.0
    wallet_age_log: float = 0.0
    wallet_tx_freq: float = 0.0          # транзакций в час
    unique_recipients_ratio: float = 0.0
    avg_tx_value_ratio: float = 0.0
    balance_drain_ratio: float = 0.0
    hour_of_day_sin: float = 0.0
    hour_of_day_cos: float = 0.0
    day_of_week_sin: float = 0.0
    day_of_week_cos: float = 0.0
    is_contract: float = 0.0
    is_new_recipient: float = 0.0
    is_large_value: float = 0.0
    is_high_gas: float = 0.0
    recipient_risk_score: float = 0.0
    method_is_approve: float = 0.0
    method_is_transfer: float = 0.0
    method_is_swap: float = 0.0
    method_is_mint: float = 0.0
    method_is_unknown: float = 0.0
    consecutive_tx_count: float = 0.0
    time_since_last_tx_log: float = 0.0
    chain_eth: float = 1.0
    chain_bsc: float = 0.0
    chain_polygon: float = 0.0

    def to_array(self) -> np.ndarray:
        return np.array([
            self.value_log, self.gas_price_zscore, self.gas_limit_ratio,
            self.wallet_age_log, self.wallet_tx_freq, self.unique_recipients_ratio,
            self.avg_tx_value_ratio, self.balance_drain_ratio,
            self.hour_of_day_sin, self.hour_of_day_cos,
            self.day_of_week_sin, self.day_of_week_cos,
            self.is_contract, self.is_new_recipient, self.is_large_value,
            self.is_high_gas, self.recipient_risk_score,
            self.method_is_approve, self.method_is_transfer,
            self.method_is_swap, self.method_is_mint, self.method_is_unknown,
            self.consecutive_tx_count, self.time_since_last_tx_log,
            self.chain_eth, self.chain_bsc, self.chain_polygon,
        ], dtype=np.float32)

    @classmethod
    def size(cls) -> int:
        return 27


# ==================== Naive Bayes Classifier ====================

class TransactionClassifier:
    """
    Классификатор транзакций: SAFE / SUSPICIOUS / ATTACK.
    
    Использует упрощённый Gaussian Naive Bayes, не требующий sklearn.
    Полностью портативный и встраиваемый.
    """

    CLASSES = ["safe", "suspicious", "attack"]

    def __init__(self):
        self.class_priors: dict[str, float] = {}
        self.means: dict[str, np.ndarray] = {}
        self.stds: dict[str, np.ndarray] = {}
        self._trained = False

    def fit(self, X: np.ndarray, y: np.ndarray):
        """
        Обучение классификатора.
        X: матрица признаков (N x 27)
        y: метки классов (N,)
        """
        n_features = X.shape[1]
        
        for cls in self.CLASSES:
            mask = (y == cls)
            n_samples = mask.sum()
            
            self.class_priors[cls] = n_samples / len(y) if len(y) > 0 else 1/3
            
            if n_samples > 0:
                cls_data = X[mask]
                self.means[cls] = cls_data.mean(axis=0)
                self.stds[cls] = cls_data.std(axis=0) + 1e-6  # Сглаживание
            else:
                self.means[cls] = np.zeros(n_features)
                self.stds[cls] = np.ones(n_features)

        self._trained = True

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        """
        Возвращает вероятности для каждого класса.
        X: матрица признаков (N x 27) или один вектор (27,)
        """
        if not self._trained:
            return np.array([[1/3, 1/3, 1/3]])

        if X.ndim == 1:
            X = X.reshape(1, -1)

        n_samples = X.shape[0]
        probs = np.zeros((n_samples, len(self.CLASSES)))

        for i, cls in enumerate(self.CLASSES):
            mean = self.means[cls]
            std = self.stds[cls]
            
            # Gaussian log-likelihood
            log_likelihood = -0.5 * np.sum(
                ((X - mean) / std) ** 2 + np.log(2 * np.pi * std ** 2),
                axis=1
            )
            
            log_prior = math.log(self.class_priors[cls] + 1e-9)
            probs[:, i] = log_likelihood + log_prior

        # Softmax
        probs = np.exp(probs - probs.max(axis=1, keepdims=True))
        probs /= probs.sum(axis=1, keepdims=True)
        
        return probs

    def predict(self, X: np.ndarray) -> list[str]:
        """Предсказывает класс для каждого сэмпла"""
        probs = self.predict_proba(X)
        indices = np.argmax(probs, axis=1)
        return [self.CLASSES[i] for i in indices]

    def predict_single(self, features: TxFeatureVector) -> dict:
        """Предсказание для одной транзакции с детализацией"""
        probs = self.predict_proba(features.to_array())[0]
        pred_class = self.CLASSES[np.argmax(probs)]
        return {
            "prediction": pred_class,
            "confidence": float(probs.max()),
            "probabilities": {
                cls: round(float(p), 4)
                for cls, p in zip(self.CLASSES, probs)
            },
        }

    def save(self, path: Path | None = None):
        """Сохраняет модель"""
        path = path or (MODELS_DIR / "tx_classifier.json")
        data = {
            "class_priors": self.class_priors,
            "means": {k: v.tolist() for k, v in self.means.items()},
            "stds": {k: v.tolist() for k, v in self.stds.items()},
        }
        with open(path, "w") as f:
            json.dump(data, f)

    def load(self, path: Path | None = None):
        """Загружает модель"""
        path = path or (MODELS_DIR / "tx_classifier.json")
        if not path.exists():
            return False

        with open(path) as f:
            data = json.load(f)

        self.class_priors = data["class_priors"]
        self.means = {k: np.array(v) for k, v in data["means"].items()}
        self.stds = {k: np.array(v) for k, v in data["stds"].items()}
        self._trained = True
        return True

    def train_on_synthetic_data(self, n_samples: int = 1000):
        """
        Обучает классификатор на синтетических данных.
        Полезно для холодного старта до получения реальных данных.
        """
        np.random.seed(42)
        n_features = TxFeatureVector.size()
        
        X = []
        y = []
        
        for _ in range(n_samples):
            cls = random.choices(self.CLASSES, weights=[0.7, 0.2, 0.1])[0]
            
            if cls == "safe":
                vec = TxFeatureVector(
                    value_log=random.uniform(-2, 2),
                    gas_price_zscore=random.uniform(-1, 1.5),
                    gas_limit_ratio=random.uniform(0.5, 1.5),
                    wallet_age_log=random.uniform(1, 4),
                    wallet_tx_freq=random.uniform(0.01, 2),
                    unique_recipients_ratio=random.uniform(0.1, 0.8),
                    avg_tx_value_ratio=random.uniform(0.5, 2),
                    balance_drain_ratio=random.uniform(0, 0.5),
                    hour_of_day_sin=random.uniform(-1, 1),
                    hour_of_day_cos=random.uniform(-1, 1),
                    is_new_recipient=random.choice([0, 0, 0, 1]),
                    is_large_value=random.choice([0, 0, 1]),
                    is_high_gas=random.choice([0, 0, 0, 1]),
                    recipient_risk_score=random.uniform(0, 0.3),
                    method_is_transfer=random.choice([0, 1, 1]),
                    method_is_approve=random.choice([0, 0, 1]),
                )
            elif cls == "suspicious":
                vec = TxFeatureVector(
                    value_log=random.uniform(0, 4),
                    gas_price_zscore=random.uniform(0.5, 3),
                    gas_limit_ratio=random.uniform(0.3, 2),
                    wallet_tx_freq=random.uniform(0.5, 10),
                    unique_recipients_ratio=random.uniform(0.5, 1),
                    avg_tx_value_ratio=random.uniform(0.1, 5),
                    balance_drain_ratio=random.uniform(0.3, 0.9),
                    is_new_recipient=random.choice([0, 1, 1]),
                    is_large_value=random.choice([0, 1]),
                    is_high_gas=random.choice([0, 1]),
                    recipient_risk_score=random.uniform(0.2, 0.6),
                    method_is_approve=random.choice([0, 1]),
                    method_is_unknown=random.choice([0, 1, 1]),
                )
            else:  # attack
                vec = TxFeatureVector(
                    value_log=random.uniform(0, 5),
                    gas_price_zscore=random.uniform(2, 6),
                    gas_limit_ratio=random.uniform(0.1, 3),
                    wallet_age_log=random.uniform(0, 1),
                    wallet_tx_freq=random.uniform(5, 50),
                    unique_recipients_ratio=random.uniform(0.8, 1),
                    avg_tx_value_ratio=random.uniform(5, 100),
                    balance_drain_ratio=random.uniform(0.8, 1),
                    is_new_recipient=1,
                    is_large_value=1,
                    is_high_gas=1,
                    recipient_risk_score=random.uniform(0.6, 1),
                    method_is_approve=random.choice([0, 1]),
                    method_is_unknown=random.choice([0, 1]),
                )

            X.append(vec.to_array())
            y.append(cls)

        self.fit(np.array(X), np.array(y))


# ==================== Pattern Recognizer ====================

class AttackPatternRecognizer:
    """
    Распознаватель паттернов атак.
    Ищет известные сигнатуры атак в последовательностях транзакций.
    """

    # Сигнатуры известных атак (первые 4 байта keccak256)
    ATTACK_SIGNATURES = {
        # Reentrancy
        "0x3a53857b": {"name": "Reentrancy Attack", "severity": 0.95},
        "0xf9eaee0d": {"name": "Cross-function Reentrancy", "severity": 0.9},
        # Flash Loan
        "0x7c025200": {"name": "Flash Loan (AAVE)", "severity": 0.3},
        "0xab9c4b5d": {"name": "Flash Loan (dYdX)", "severity": 0.3},
        "0xbd5a8700": {"name": "Flash Swap (Uniswap V2)", "severity": 0.3},
        # Sandwich
        "0x022c0d9f": {"name": "swap() — Sandwich Target", "severity": 0.4},
        # Rug Pull
        "0x42966c68": {"name": "burn() — Possible Rug Pull", "severity": 0.7},
        "0x8456cb59": {"name": "pause() — Suspicious Pause", "severity": 0.5},
        # Oracle Manipulation
        "0x0902f1ac": {"name": "getReserves() — Oracle Query", "severity": 0.3},
        "0xd06ca61f": {"name": "getAmountsOut() — Price Query", "severity": 0.3},
        # Approval Abuse
        "0x095ea7b3": {"name": "approve() — Token Approval", "severity": 0.25},
        "0xa9059cbb": {"name": "transfer() — Token Transfer", "severity": 0.1},
        # Access Control
        "0xf2fde38b": {"name": "transferOwnership()", "severity": 0.6},
        "0x8da5cb5b": {"name": "owner() — Ownership Query", "severity": 0.1},
        # Draining
        "0x2e1a7d4d": {"name": "withdraw() — WETH Unwrap", "severity": 0.3},
        "0xd0e30db0": {"name": "deposit() — WETH Deposit", "severity": 0.1},
    }

    @classmethod
    def identify_attack_pattern(cls, transactions: list[dict]) -> list[dict]:
        """
        Анализирует последовательность транзакций на известные паттерны атак.
        
        transactions: список с ключами method_signature, from, to, value, timestamp
        """
        findings = []
        sigs_seen = defaultdict(list)

        # Группируем по сигнатурам
        for i, tx in enumerate(transactions):
            sig = tx.get("method_signature", "")[:10]
            if sig in cls.ATTACK_SIGNATURES:
                sigs_seen[sig].append(i)

        # Reentrancy: повторные вызовы с одного адреса за короткое время
        if "0x3a53857b" in sigs_seen and len(sigs_seen["0x3a53857b"]) >= 2:
            indices = sigs_seen["0x3a53857b"]
            times = [transactions[i]["timestamp"] for i in indices]
            if max(times) - min(times) < 60:  # В пределах минуты
                findings.append({
                    "pattern": "Reentrancy Attack (Multi-call)",
                    "confidence": 0.95,
                    "tx_indices": indices,
                    "description": "Обнаружены повторные reentrancy-вызовы в течение 60 секунд.",
                })

        # Flash Loan + Swap + Repay = арбитраж/атака
        flash_sigs = {"0x7c025200", "0xab9c4b5d", "0xbd5a8700"}
        swap_sigs = {"0x022c0d9f", "0x38ed1739", "0x7ff36ab5"}
        
        has_flash = any(s in sigs_seen for s in flash_sigs)
        has_swap = any(s in sigs_seen for s in swap_sigs)
        
        if has_flash and has_swap:
            findings.append({
                "pattern": "Flash Loan Attack Pattern",
                "confidence": 0.7,
                "description": "Flash loan + swap в одной транзакции — возможна манипуляция ценой.",
            })

        # Approval + TransferFrom больших сумм = потенциальный дрен
        if "0x095ea7b3" in sigs_seen:
            findings.append({
                "pattern": "Token Approval Detected",
                "confidence": 0.4,
                "tx_indices": sigs_seen["0x095ea7b3"],
                "description": "Выдан approval. Проверьте, кому выдаётся разрешение.",
            })

        return findings

    @classmethod
    def calculate_batch_anomaly_score(cls, transactions: list[dict]) -> float:
        """
        Вычисляет аномальность пачки транзакций.
        Использует частоту уникальных сигнатур и временну́ю плотность.
        """
        if len(transactions) < 2:
            return 0.0

        # Временная плотность (транзакций в минуту)
        times = [t["timestamp"] for t in transactions]
        time_span_min = (max(times) - min(times)) / 60
        if time_span_min < 0.01:
            time_span_min = 0.01
        tx_per_minute = len(transactions) / time_span_min

        # Плотность сигнатур атак
        attack_sigs = sum(
            1 for t in transactions
            if t.get("method_signature", "")[:10] in cls.ATTACK_SIGNATURES
        )
        attack_ratio = attack_sigs / len(transactions)

        # Комбинированный скор
        density_score = min(tx_per_minute / 20, 1.0)  # >20 tx/мин = подозрительно
        attack_score = attack_ratio

        return round(0.5 * density_score + 0.5 * attack_score, 4)
