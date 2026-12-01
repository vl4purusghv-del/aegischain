"""
AegisChain — сетевой агент-наблюдатель (правила, без ИИ).

Права ограничены и обратимы: агент только поднимает/снимает локальный троттлинг
RPC и шлёт уведомления. Консенсусные правила он не меняет.

Работает при отключённом ИИ/сети: чистые правила над счётчиками.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field

MEMPOOL_WARN = 2000
MEMPOOL_CRITICAL = 5000
BURST_TX = 8             # tx за окно
BURST_WINDOW = 1.0       # сек
THROTTLE_SECONDS = 60


@dataclass
class ObserverState:
    throttle_until: float = 0.0
    last_alert_at: float = 0.0
    alerts_emitted: int = 0
    tx_times: deque = field(default_factory=lambda: deque(maxlen=256))


class NetworkObserverAgent:
    """Наблюдатель: метрики → объяснимое уведомление + обратимый троттлинг."""

    def __init__(self):
        self.state = ObserverState()

    def throttled(self) -> bool:
        return time.time() < self.state.throttle_until

    def throttle_left(self) -> int:
        return max(0, int(self.state.throttle_until - time.time()))

    def _throttle(self) -> None:
        self.state.throttle_until = time.time() + THROTTLE_SECONDS

    def _debounce(self) -> bool:
        now = time.time()
        if now - self.state.last_alert_at < 2.0:
            return True
        self.state.last_alert_at = now
        return False

    def on_tx(self, mempool_size: int) -> list[dict]:
        """Событие: принята транзакция. Возвращает алерты (level,title,body)."""
        now = time.time()
        self.state.tx_times.append(now)
        out: list[dict] = []

        recent = [t for t in self.state.tx_times if now - t <= BURST_WINDOW]
        if len(recent) >= BURST_TX and not self._debounce():
            out.append(self._alert("info", "Tx burst detected",
                                   f"{len(recent)} tx in {BURST_WINDOW}s — возможен спам/бот"))

        if mempool_size >= MEMPOOL_CRITICAL:
            self._throttle()
            if not self._debounce():
                out.append(self._alert("critical", "Mempool overload",
                                       f"{mempool_size} tx в мемпуле — локальный троттлинг {THROTTLE_SECONDS}s"))
        elif mempool_size >= MEMPOOL_WARN:
            if not self._debounce():
                out.append(self._alert("warn", "Mempool congestion",
                                       f"{mempool_size} tx в мемпуле"))
        return out

    def on_block(self, tx_count: int, failed_ratio: float = 0.0) -> list[dict]:
        out: list[dict] = []
        if tx_count > 500:
            out.append(self._alert("warn", "Large block", f"{tx_count} tx в блоке"))
        if failed_ratio > 0.5 and tx_count > 0:
            out.append(self._alert("warn", "High invalid ratio",
                                   f"{failed_ratio:.0%} отклонённых tx"))
        return out

    def _alert(self, level: str, title: str, body: str) -> dict:
        self.state.alerts_emitted += 1
        return {"level": level, "title": title, "body": body, "ts": time.time()}

    def status(self) -> dict:
        return {
            "throttled": self.throttled(),
            "throttle_left_s": self.throttle_left(),
            "alerts_emitted": self.state.alerts_emitted,
        }


observer = NetworkObserverAgent()
