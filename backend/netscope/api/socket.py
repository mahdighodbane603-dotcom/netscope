"""Live updates: pushes the dashboard state once a second."""

from __future__ import annotations

import asyncio
import contextlib

from fastapi import APIRouter
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.websockets import WebSocket, WebSocketDisconnect

from netscope.api.schemas import SocketOptions
from netscope.api.security import same_origin, token_matches

INTERVAL = 1.0
LOGIN_TIMEOUT = 5.0
POLICY_VIOLATION = 1008

router = APIRouter()


@router.websocket("/api/ws")
async def live_updates(websocket: WebSocket) -> None:
    """Protocol: the client first sends SocketOptions with the token, then may
    send new options at any time. The server answers with states only."""
    if not same_origin(websocket):
        await websocket.close(POLICY_VIOLATION)
        return
    await websocket.accept()
    with contextlib.suppress(WebSocketDisconnect):
        options = await _login(websocket)
        if options is None:
            await websocket.close(POLICY_VIOLATION, "Wrong token")
        else:
            await _push(websocket, options)


async def _login(websocket: WebSocket) -> SocketOptions | None:
    # The token travels in a message because URLs tend to end up in logs.
    try:
        async with asyncio.timeout(LOGIN_TIMEOUT):
            options = SocketOptions.model_validate_json(await websocket.receive_text())
    except (TimeoutError, ValidationError, KeyError):
        return None
    return options if token_matches(websocket, options.token) else None


async def _push(websocket: WebSocket, options: SocketOptions) -> None:
    state = websocket.app.state
    incoming = asyncio.create_task(websocket.receive_text())
    try:
        while True:
            snapshot = await run_in_threadpool(state.manager.snapshot, options.window)
            if options.privacy:
                devices = snapshot.get("devices", [])
                state.redactor.remember(d[f] for d in devices for f in ("hostname", "label"))
                snapshot = await run_in_threadpool(state.redactor.apply, snapshot)
            await websocket.send_json(snapshot)
            # Changed options take effect at once instead of on the next tick.
            done, _ = await asyncio.wait({incoming}, timeout=INTERVAL)
            if done:
                try:
                    options = SocketOptions.model_validate_json(incoming.result())
                except (ValidationError, KeyError):
                    await websocket.close(POLICY_VIOLATION, "Invalid options")
                    return
                incoming = asyncio.create_task(websocket.receive_text())
    finally:
        incoming.cancel()
        with contextlib.suppress(BaseException):
            await incoming
