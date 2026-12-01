"""Pydantic-схемы запросов/ответов."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

ADDR_REGEX = r"^0x[a-fA-F0-9]{40}$"


# ==================== Auth ====================

class UserRegister(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    full_name: str | None = Field(default=None, max_length=255)

    @field_validator("password")
    @classmethod
    def _strength(cls, v: str) -> str:
        if not any(c.isdigit() for c in v) or not any(c.isalpha() for c in v):
            raise ValueError("Password must contain letters and digits")
        return v


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class RefreshRequest(BaseModel):
    refresh_token: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: EmailStr
    full_name: str | None
    role: str
    is_active: bool
    is_verified: bool
    created_at: datetime


# ==================== API keys ====================

class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: str = "read,assess"


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    prefix: str
    is_active: bool
    created_at: datetime


class ApiKeyCreated(ApiKeyOut):
    full_key: str  # Показывается только один раз


# ==================== Wallets ====================

class WalletCreate(BaseModel):
    address: str = Field(pattern=ADDR_REGEX)
    chain: str = "ethereum"
    label: str | None = Field(default=None, max_length=120)
    protection_level: Literal["standard", "paranoid", "watch"] = "standard"


class WalletOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    address: str
    chain: str
    label: str | None
    protection_level: str
    is_active: bool
    created_at: datetime


# ==================== Risk ====================

class RiskRequest(BaseModel):
    from_address: str = Field(pattern=ADDR_REGEX)
    to_address: str = Field(pattern=ADDR_REGEX)
    value_eth: float = Field(ge=0)
    chain: str = "ethereum"
    gas_price_gwei: float = 0.0
    data: str = ""
    use_rpc_enrichment: bool = False


class RiskResult(BaseModel):
    assessment_id: str
    risk_score: float
    risk_level: str
    flags: list[str]
    details: dict[str, str]
    recommendation: str
    should_block: bool
    requires_2fa: bool


# ==================== Phishing ====================

class PhishingCheck(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    check_content: bool = False
    html_content: str = ""


class PhishingResult(BaseModel):
    url: str
    is_phishing: bool
    confidence: float
    risk_factors: list[str]
    recommendation: str
    target_brand: str = ""


# ==================== Audit ====================

class AuditRequest(BaseModel):
    source_code: str = Field(min_length=1, max_length=500_000)
    language: Literal["solidity", "vyper"] = "solidity"
    contract_name: str = Field(default="Contract", max_length=120)


class VulnerabilityOut(BaseModel):
    id: str
    title: str
    severity: str
    description: str
    line_number: int
    code_snippet: str
    fix_suggestion: str
    cwe_id: str
    cvss_score: float


class AuditResult(BaseModel):
    contract_name: str
    language: str
    security_score: float
    summary: str
    vulnerabilities: list[VulnerabilityOut]
    counts: dict[str, int]
    recommendations: list[str]


# ==================== Anomaly ====================

class AnomalyTx(BaseModel):
    tx_hash: str = ""
    from_address: str | None = None
    to_address: str = ""
    value_eth: float = 0.0
    gas_price_gwei: float = 0.0
    gas_used: int = 0
    timestamp: float
    chain: str = "ethereum"
    method_signature: str = ""
    is_contract_interaction: bool = False


class AnomalyScan(BaseModel):
    wallet_address: str = Field(pattern=ADDR_REGEX)
    recent_transactions: list[AnomalyTx] = Field(default_factory=list)


class AnomalyOut(BaseModel):
    type: str
    severity: float
    description: str
    tx_hash: str
    value_eth: float
    recommendation: str


# ==================== Behavioral ====================

class KeystrokeIn(BaseModel):
    key: str = ""
    press_time_ms: float
    release_time_ms: float
    duration_ms: float
    time_since_prev_ms: float


class MouseIn(BaseModel):
    x: float
    y: float
    timestamp_ms: float
    event_type: str = "move"
    velocity: float = 0.0
    acceleration: float = 0.0
    curvature: float = 0.0


class BehavioralEnroll(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    keystroke_events: list[KeystrokeIn] = Field(min_length=5)
    mouse_events: list[MouseIn] = Field(min_length=10)


class BehavioralVerify(BaseModel):
    user_id: str = Field(min_length=1, max_length=128)
    keystroke_events: list[KeystrokeIn] = Field(min_length=1)
    mouse_events: list[MouseIn] = Field(min_length=1)


class BehavioralResult(BaseModel):
    verified: bool
    confidence: float
    reason: str
    scores: dict[str, float]


# ==================== Shield ====================

class ShieldRequest(BaseModel):
    from_address: str = Field(pattern=ADDR_REGEX)
    to_address: str = Field(pattern=ADDR_REGEX)
    value_eth: float = Field(ge=0)
    chain: str = "ethereum"
    gas_price_gwei: float = 0.0
    url: str = ""
    html_content: str = ""
    user_id: str = ""
    advanced_checks: bool = True


class ShieldResult(BaseModel):
    request_id: str
    verdict: Literal["APPROVE", "WARN", "BLOCK"]
    composite_score: float
    checks: dict
    warnings: list[str]


# ==================== Alerts ====================

class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    level: str
    title: str
    body: str
    is_read: bool
    created_at: datetime
