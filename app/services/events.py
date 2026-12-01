"""
AI Crypto Shield — Realtime events (WebSocket broadcast) + Telegram alerts.
"""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict

from fastapi import WebSocket

from app.config import settings


class ConnectionManager:
    """Управляет WebSocket-подписками по владельцу."""

    def __init__(self):
        self._conns: dict[int, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, owner_id: int) -> None:
        await websocket.accept()
        async with self._lock:
            self._conns[owner_id].add(websocket)

    async def disconnect(self, websocket: WebSocket, owner_id: int) -> None:
        async with self._lock:
            self._conns[owner_id].discard(websocket)
            if not self._conns[owner_id]:
                self._conns.pop(owner_id, None)

    async def broadcast(self, owner_id: int, event: dict) -> None:
        dead = []
        for ws in list(self._conns.get(owner_id, ())):
            try:
                await ws.send_text(json.dumps(event))
            except Exception:
                dead.append(ws)
        for ws in dead:
            await self.disconnect(ws, owner_id)


manager = ConnectionManager()


async def send_telegram(text: str) -> bool:
    """Отправляет алерт в Telegram (best-effort)."""
    if not (settings.TELEGRAM_BOT_TOKEN and settings.TELEGRAM_ALERT_CHAT_ID):
        return False
    try:
        import httpx
        url = f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/sendMessage"
        async with httpx.AsyncClient(timeout=8) as client:
            resp = await client.post(url, json={
                "chat_id": settings.TELEGRAM_ALERT_CHAT_ID,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            })
            return resp.status_code == 200
    except Exception:
        return False


async def notify(owner_id: int | None, level: str, title: str, body: str) -> None:
    """Публикует алерт в WebSocket и Telegram."""
    event = {"type": "alert", "level": level, "title": title, "body": body}
    if owner_id is not None:
        await manager.broadcast(owner_id, event)
    icon = {"critical": "🔴", "warn": "⚠️", "info": "ℹ️"}.get(level, "•")
    await send_telegram(f"{icon} <b>{title}</b>\n{body}")
