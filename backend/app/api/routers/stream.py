"""WebSocket live telemetry & incident stream router."""

from __future__ import annotations

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app.core.security import resolve_principal

ws_router = APIRouter()


@ws_router.websocket("/ws/live")
async def live_stream(websocket: WebSocket, api_key: str | None = Query(default=None)) -> None:
    header_key = websocket.headers.get("x-api-key")
    if resolve_principal(header_key or api_key) is None:
        await websocket.close(code=1008, reason="Unauthorized")
        return
    hub = websocket.app.state.ws_hub
    await hub.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "message": "SCADA OT-SIEM live stream ready"})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(websocket)
    except Exception:
        hub.disconnect(websocket)
