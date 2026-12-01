"""
AI Crypto Shield — Config Module
Централизованная конфигурация системы защиты
"""

import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent

# ============ Основные настройки ============
APP_NAME = "AI Crypto Shield"
VERSION = "1.0.0"
DEBUG = os.getenv("DEBUG", "false").lower() == "true"
SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-production-32chars!")

# ============ Пути ============
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "ml" / "models"
TRAINING_DIR = BASE_DIR / "training"

for d in [DATA_DIR, MODELS_DIR, TRAINING_DIR]:
    d.mkdir(parents=True, exist_ok=True)

# ============ Risk Engine ============
RISK_THRESHOLD = {
    "low": 0.3,       # До 30% — низкий риск
    "medium": 0.6,    # 30-60% — средний риск (требует проверки)
    "high": 0.85,     # 60-85% — высокий риск (блокировка)
    "critical": 1.0,  # 85%+ — критический (мгновенная блокировка + уведомление)
}

# Флаги риска и их веса
RISK_FLAGS = {
    "destination_is_mixer": 0.35,
    "destination_is_sanctioned": 0.95,
    "destination_is_darknet": 0.80,
    "destination_new_wallet": 0.15,
    "amount_unusual": 0.30,
    "amount_max_wallet": 0.50,
    "high_gas_price": 0.10,          # Признак спешки (атака)
    "tx_clustering_attack": 0.70,     # Группировка транзакций
    "time_anomaly": 0.25,             # Необычное время
    "geolocation_mismatch": 0.40,
    "known_exploit_contract": 0.90,
    "flash_loan_pattern": 0.75,
    "reentrancy_attempt": 0.85,
    "frontrunning_detected": 0.65,
    "wallet_age_hours": 0.25,         # Кошельку < 24 часов
    "interacted_with_scam": 0.55,
    "simulation_diverged": 0.70,      # Симуляция != ожидаемый результат
}

# ============ Behavioral Auth ============
BEHAVIORAL_SAMPLES_MIN = 15          # Минимум образцов для профиля
BEHAVIORAL_CONFIDENCE = 0.80         # Порог уверенности для пропуска
KEYSTROKE_WEIGHT = 0.4
MOUSE_WEIGHT = 0.35
PATTERN_WEIGHT = 0.25

# ============ Anomaly Detection ============
ANOMALY_LOOKBACK_HOURS = 168         # 7 дней истории
ANOMALY_ZSCORE_THRESHOLD = 3.0       # Стандартное отклонение
ANOMALY_MIN_TX_FOR_PROFILE = 10      # Минимум транзакций для профиля

# ============ API ============
API_HOST = os.getenv("API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("API_PORT", "8443"))
API_WORKERS = int(os.getenv("API_WORKERS", "4"))
RATE_LIMIT_PER_MINUTE = int(os.getenv("RATE_LIMIT", "60"))

# ============ Blockchain RPC Endpoints ============
RPC_ENDPOINTS = {
    "ethereum": os.getenv("ETH_RPC", "https://eth.llamarpc.com"),
    "bsc": os.getenv("BSC_RPC", "https://bsc-dataseed.binance.org"),
    "polygon": os.getenv("POLYGON_RPC", "https://polygon-rpc.com"),
    "arbitrum": os.getenv("ARBITRUM_RPC", "https://arb1.arbitrum.io/rpc"),
    "optimism": os.getenv("OPTIMISM_RPC", "https://mainnet.optimism.io"),
    "base": os.getenv("BASE_RPC", "https://mainnet.base.org"),
}

# ============ Threats Intelligence ============
THREAT_INTEL_SOURCES = [
    "https://raw.githubusercontent.com/crytic/blockchain-threat-intelligence/main/data/sanctioned_addresses.json",
    "https://raw.githubusercontent.com/ethereum-lists/evm-scam-database/main/addresses.json",
]

# ============ Simulation ============
TENDERLY_API_KEY = os.getenv("TENDERLY_API_KEY", "")
SIMULATION_ENABLED = bool(TENDERLY_API_KEY)
