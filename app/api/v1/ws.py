"""WebSocket-роутер для realtime-алертов."""

from __future__ import annotations

from jose import JWTError
from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app import security
from app.database import async_session_factory
from app.models import User
from app.services.events import manager

router = APIRouter()


@router.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket, token: str = Query(...)):
    try:
        claims = security.decode_token(token, "access")
        user_id = int(claims["sub"])
    except (JWTError, KeyError, ValueError):
        await websocket.close(code=4401)
        return

    async with async_session_factory() as db:
        user = await db.get(User, user_id)
        if user is None or not user.is_active:
            await websocket.close(code=4403)
            return

    await manager.connect(websocket, user_id)
    try:
        await websocket.send_text('{"type":"connected"}')
        while True:
            # поддерживаем соединение (ping от клиента)
            await websocket.receive_text()
    except WebSocketDisconnect:
        await manager.disconnect(websocket, user_id)
