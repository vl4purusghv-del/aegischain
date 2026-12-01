"""AegisChain — исключения."""

from __future__ import annotations


class ChainError(Exception):
    """Базовое исключение цепочки."""


class TxValidationError(ChainError):
    """Транзакция невалидна."""


class BlockValidationError(ChainError):
    """Блок невалиден."""


class MempoolError(ChainError):
    """Ошибка мемпула."""


class InsufficientFunds(TxValidationError):
    """Недостаточно средств."""


class ReplayError(TxValidationError):
    """Повтор nonce / payload (replay)."""
