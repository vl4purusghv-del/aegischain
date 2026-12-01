"""ORM-модели AI Crypto Shield."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, TimestampMixin


class UserRole(str, Enum):
    USER = "user"
    ANALYST = "analyst"
    ADMIN = "admin"


class User(Base, TimestampMixin):
    """Пользователь системы (API-клиент, оператор)."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str | None] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default=UserRole.USER.value, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    api_quota_per_day: Mapped[int] = mapped_column(Integer, default=10_000, nullable=False)
    api_calls_today: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    quota_reset_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    wallets: Mapped[list["TrackedWallet"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )
    api_keys: Mapped[list["ApiKey"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )


class ApiKey(Base, TimestampMixin):
    """API-ключ для программного доступа."""

    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    hashed_key: Mapped[str] = mapped_column(String(128), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    scopes: Mapped[str] = mapped_column(Text, default="read,assess", nullable=False)

    owner: Mapped[User] = relationship(back_populates="api_keys")


class TrackedWallet(Base, TimestampMixin):
    """Кошелёк под защитой."""

    __tablename__ = "tracked_wallets"
    __table_args__ = (UniqueConstraint("owner_id", "address", "chain", name="uq_wallet_owner_addr"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    address: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    chain: Mapped[str] = mapped_column(String(20), default="ethereum", nullable=False)
    label: Mapped[str | None] = mapped_column(String(120))
    protection_level: Mapped[str] = mapped_column(String(20), default="standard", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    balance_wei: Mapped[str] = mapped_column(String(78), default="0")

    owner: Mapped[User] = relationship(back_populates="wallets")
    assessments: Mapped[list["RiskAssessmentRecord"]] = relationship(
        back_populates="wallet", cascade="all, delete-orphan"
    )


class RiskAssessmentRecord(Base, TimestampMixin):
    """Сохранённая оценка риска."""

    __tablename__ = "risk_assessments"
    __table_args__ = (
        Index("ix_assess_wallet_created", "wallet_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    wallet_id: Mapped[int | None] = mapped_column(ForeignKey("tracked_wallets.id", ondelete="CASCADE"))
    from_address: Mapped[str] = mapped_column(String(64), index=True)
    to_address: Mapped[str] = mapped_column(String(64), index=True)
    chain: Mapped[str] = mapped_column(String(20), default="ethereum")
    value_eth: Mapped[float] = mapped_column(Float)
    risk_score: Mapped[float] = mapped_column(Float)
    risk_level: Mapped[str] = mapped_column(String(20))
    flags_json: Mapped[str] = mapped_column(Text, default="[]")
    verdict: Mapped[str] = mapped_column(String(20), default="APPROVE")
    blocked: Mapped[bool] = mapped_column(Boolean, default=False)

    wallet: Mapped[TrackedWallet | None] = relationship(back_populates="assessments")


class PhishingRecord(Base, TimestampMixin):
    """История проверок URL на фишинг."""

    __tablename__ = "phishing_checks"

    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    is_phishing: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    target_brand: Mapped[str | None] = mapped_column(String(100))
    factors_json: Mapped[str] = mapped_column(Text, default="[]")


class ThreatEntity(Base, TimestampMixin):
    """Запись threat-intelligence (адрес под санкциями / скам / миксер)."""

    __tablename__ = "threat_entities"
    __table_args__ = (UniqueConstraint("address", "chain", "category", name="uq_threat_entity"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    chain: Mapped[str] = mapped_column(String(20), default="any", nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False)  # mixer/sanctioned/scam/darknet
    label: Mapped[str | None] = mapped_column(String(255))
    source: Mapped[str | None] = mapped_column(String(120))
    severity: Mapped[float] = mapped_column(Float, default=0.8)


class Alert(Base, TimestampMixin):
    """Уведомление о событии безопасности."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    wallet_id: Mapped[int | None] = mapped_column(ForeignKey("tracked_wallets.id", ondelete="CASCADE"))
    level: Mapped[str] = mapped_column(String(20), default="info")  # info/warn/critical
    title: Mapped[str] = mapped_column(String(255))
    body: Mapped[str] = mapped_column(Text)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False)
    delivered_telegram: Mapped[bool] = mapped_column(Boolean, default=False)


class BehavioralProfileRecord(Base, TimestampMixin):
    """Поведенческий профиль (персистентная копия)."""

    __tablename__ = "behavioral_profiles"
    __table_args__ = (UniqueConstraint("user_ref", name="uq_behavioral_user"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_ref: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    samples: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    profile_json: Mapped[str] = mapped_column(Text, default="{}")


class AuditLog(Base):
    """Аудит-лог безопасности."""

    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_created", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(Integer, index=True)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    ip: Mapped[str | None] = mapped_column(String(64))
    detail: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
