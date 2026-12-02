"""
AI Crypto Shield — Application Configuration
Строго типизированная конфигурация через pydantic-settings.
"""

from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Единая конфигурация приложения (12-factor, из env/.env)"""

    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ===== Приложение =====
    APP_NAME: str = "AI Crypto Shield"
    APP_ENV: Literal["development", "staging", "production", "test"] = "development"
    DEBUG: bool = False
    VERSION: str = "1.0.0"
    SECRET_KEY: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    API_HOST: str = "127.0.0.1"
    API_PORT: int = 8443
    API_PREFIX: str = "/api/v1"

    # ===== Безопасность =====
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    JWT_ALGORITHM: str = "HS256"
    PASSWORD_MIN_LENGTH: int = 10
    RATE_LIMIT_PER_MINUTE: int = 120
    CORS_ORIGINS: str = "*"

    # ===== База данных =====
    DATABASE_URL: str = f"sqlite+aiosqlite:///{BASE_DIR / 'data' / 'shield.db'}"
    DB_ECHO: bool = False
    DB_POOL_SIZE: int = 10

    # ===== Redis (кеш, rate-limit, pub/sub) =====
    REDIS_URL: str = ""  # Пусто = in-memory fallback

    # ===== Данные / ML =====
    DATA_DIR: Path = BASE_DIR / "data"
    MODELS_DIR: Path = BASE_DIR / "ml" / "models"
    TRAINING_DIR: Path = BASE_DIR / "training"

    # ===== Risk Engine =====
    RISK_LOW: float = 0.3
    RISK_MEDIUM: float = 0.6
    RISK_HIGH: float = 0.85
    RISK_CRITICAL: float = 1.0

    # ===== Поведенческая аутентификация =====
    BEHAVIORAL_SAMPLES_MIN: int = 15
    BEHAVIORAL_CONFIDENCE: float = 0.80

    # ===== Аномалии =====
    ANOMALY_LOOKBACK_HOURS: int = 168
    ANOMALY_ZSCORE_THRESHOLD: float = 3.0

    # ===== Сторонние интеграции =====
    ETHERSCAN_API_KEY: str = ""
    ALCHEMY_API_KEY: str = ""
    TENDERLY_API_KEY: str = ""
    TENDERLY_ACCOUNT: str = ""
    TENDERLY_PROJECT: str = ""
    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_ALERT_CHAT_ID: str = ""
    SEED_PEERS: str = ""  # список URL через запятую для devnet-синхронизации
    NODE_TOKEN: str = ""  # если задан — P2P-ручки требуют X-Node-Token

    # RPC endpoints (пусто = публичные по умолчанию)
    ETH_RPC_URL: str = "https://eth.llamarpc.com"
    BSC_RPC_URL: str = "https://bsc-dataseed.binance.org"
    POLYGON_RPC_URL: str = "https://polygon-rpc.com"

    # ===== Мониторинг =====
    LOG_LEVEL: str = "INFO"
    SENTRY_DSN: str = ""

    @field_validator("SECRET_KEY")
    @classmethod
    def _validate_secret(cls, v: str) -> str:
        env = os.getenv("APP_ENV", "development")
        if env in ("staging", "production") and "SECRET_KEY" not in os.environ:
            raise ValueError("SECRET_KEY must be set explicitly outside dev/test")
        if v and len(v) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters")
        return v

    @property
    def cors_origins_list(self) -> list[str]:
        if self.CORS_ORIGINS.strip() == "*":
            return ["*"]
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.APP_ENV == "production"

    @property
    def seed_peers_list(self) -> list[str]:
        return [p.strip() for p in self.SEED_PEERS.split(",") if p.strip()]

    def ensure_dirs(self) -> None:
        for d in (self.DATA_DIR, self.MODELS_DIR, self.TRAINING_DIR):
            Path(d).mkdir(parents=True, exist_ok=True)

    # ===== Совместимость со старым config =====
    @property
    def RPC_ENDPOINTS(self) -> dict[str, str]:
        return {
            "ethereum": self.ETH_RPC_URL,
            "bsc": self.BSC_RPC_URL,
            "polygon": self.POLYGON_RPC_URL,
        }


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_dirs()
    return settings


settings = get_settings()
