"""
AI Crypto Shield — Training Module
Генерация синтетических данных, обучение моделей, кросс-валидация.
"""

import json
import math
import random
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

import numpy as np

from config import TRAINING_DIR, MODELS_DIR


def generate_wallet_history(
    address: str,
    num_transactions: int = 100,
    start_days_ago: int = 90,
    is_malicious: bool = False,
) -> list[dict]:
    """
    Генерирует синтетическую историю кошелька.
    
    - Обычный кошелёк: редкие транзакции, средние суммы, дневное время
    - Вредоносный: много транзакций, высокий газ, ночное время
    """
    transactions = []
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=start_days_ago)
    current_time = start.timestamp()

    if is_malicious:
        # Вредоносный профиль
        mean_value = random.uniform(1, 50)
        mean_interval = random.uniform(0.1, 2) * 3600  # Часто
        mean_gas = random.uniform(100, 500)
        active_hours = list(range(0, 24))  # Круглосуточно
    else:
        # Нормальный профиль
        mean_value = random.uniform(0.01, 2)
        mean_interval = random.uniform(12, 72) * 3600  # Редко
        mean_gas = random.uniform(15, 40)
        active_hours = list(range(8, 23))  # Дневное время

    scam_signatures = [
        "0x095ea7b3", "0xa9059cbb", "0x3a53857b",
        "0x42966c68", "0xf2fde38b", "0x7c025200",
    ]
    normal_signatures = [
        "0xa9059cbb", "0x095ea7b3", "0x38ed1739",
        "0x7ff36ab5", "0xb6f9de95", "0xd0e30db0",
    ]

    for i in range(num_transactions):
        interval = abs(random.gauss(mean_interval, mean_interval * 0.5))
        current_time += interval

        dt = datetime.fromtimestamp(current_time, tz=timezone.utc)
        if dt.hour not in active_hours:
            # Сдвигаем на активный час
            new_hour = random.choice(active_hours)
            current_time = dt.replace(hour=new_hour).timestamp()

        value = abs(random.gauss(mean_value, mean_value * 0.3))
        gas = abs(random.gauss(mean_gas, mean_gas * 0.2))

        signatures = scam_signatures if is_malicious else normal_signatures

        tx = {
            "tx_hash": f"0x{random.getrandbits(256):064x}",
            "from_address": address,
            "to_address": f"0x{random.getrandbits(160):040x}",
            "value_eth": round(value, 6),
            "gas_price_gwei": round(gas, 2),
            "gas_used": random.randint(21000, 200000),
            "timestamp": current_time,
            "chain": "ethereum",
            "method_signature": random.choice(signatures),
            "is_contract_interaction": random.random() < 0.3,
        }
        transactions.append(tx)

    return transactions


def generate_training_dataset(
    num_wallets: int = 100,
    tx_per_wallet: int = 100,
    malicious_ratio: float = 0.15,
) -> tuple[np.ndarray, np.ndarray]:
    """
    Генерирует полный тренировочный датасет для классификатора.
    
    Returns:
        X: матрица признаков (N x 27)
        y: метки классов (N,)
    """
    from ml.tx_classifier import TxFeatureVector

    X_list = []
    y_list = []

    for i in range(num_wallets):
        is_malicious = random.random() < malicious_ratio
        address = f"0x{i:040x}"
        
        history = generate_wallet_history(
            address,
            num_transactions=tx_per_wallet,
            is_malicious=is_malicious,
        )

        cls = "attack" if is_malicious else "safe"

        for tx in history:
            # Преобразуем транзакцию в вектор признаков
            dt = datetime.fromtimestamp(tx["timestamp"], tz=timezone.utc)
            
            vec = TxFeatureVector(
                value_log=math.log10(tx["value_eth"] + 1e-9),
                gas_price_zscore=(tx["gas_price_gwei"] - 30) / 20,
                gas_limit_ratio=tx["gas_used"] / 21000,
                wallet_age_log=math.log10(max(1, 90 * 24)),
                wallet_tx_freq=tx_per_wallet / (90 * 24),
                unique_recipients_ratio=random.uniform(0.1, 1),
                avg_tx_value_ratio=1.0,
                balance_drain_ratio=random.uniform(0.8, 1) if is_malicious else random.uniform(0, 0.3),
                hour_of_day_sin=math.sin(2 * math.pi * dt.hour / 24),
                hour_of_day_cos=math.cos(2 * math.pi * dt.hour / 24),
                day_of_week_sin=math.sin(2 * math.pi * dt.weekday() / 7),
                day_of_week_cos=math.cos(2 * math.pi * dt.weekday() / 7),
                is_contract=float(tx["is_contract_interaction"]),
                is_new_recipient=float(random.random() < 0.3),
                is_large_value=float(tx["value_eth"] > 5),
                is_high_gas=float(tx["gas_price_gwei"] > 100),
                recipient_risk_score=random.uniform(0.5, 1) if is_malicious else random.uniform(0, 0.3),
                method_is_approve=float(tx["method_signature"] == "0x095ea7b3"),
                method_is_transfer=float(tx["method_signature"] == "0xa9059cbb"),
                consecutive_tx_count=random.uniform(0, 50) if is_malicious else random.uniform(0, 3),
                time_since_last_tx_log=math.log10(random.uniform(0.1, 72) * 3600 + 1),
            )

            X_list.append(vec.to_array())
            y_list.append(cls)

    return np.array(X_list), np.array(y_list)


def train_and_evaluate():
    """Обучает классификатор и оценивает точность"""
    from ml.tx_classifier import TransactionClassifier

    print("Генерация тренировочных данных...")
    X, y = generate_training_dataset(num_wallets=200, tx_per_wallet=50)

    # Разделение на train/test
    n = len(X)
    indices = np.random.permutation(n)
    split = int(n * 0.8)
    train_idx, test_idx = indices[:split], indices[split:]

    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    print(f"Train: {len(X_train)} samples, Test: {len(X_test)} samples")

    # Обучение
    clf = TransactionClassifier()
    clf.fit(X_train, y_train)

    # Оценка
    predictions = clf.predict(X_test)
    correct = sum(1 for p, t in zip(predictions, y_test) if p == t)
    accuracy = correct / len(y_test)

    print(f"Accuracy: {accuracy:.2%} ({correct}/{len(y_test)})")

    # Сохранение
    clf.save()
    print("Модель сохранена.")

    return clf, accuracy


if __name__ == "__main__":
    train_and_evaluate()
