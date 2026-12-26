"""Keeps the API for the dashboard alone.

The server only listens on 127.0.0.1, but other programs and any website open in
a browser can still reach that address. Three checks keep them out:

* a random token, new on every start, needed for every API call
* only local host names, which stops DNS rebinding
* a same-origin check on the WebSocket, which browsers do not do themselves
"""

from __future__ import annotations

import secrets
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.websockets import WebSocket

LOCAL_HOSTS = ["127.0.0.1", "localhost"]

RESPONSE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; object-src 'none'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
}

_bearer = HTTPBearer(auto_error=False, description="Printed in the start link after `#token=`")


def token_matches(request: Request | WebSocket, candidate: str) -> bool:
    return secrets.compare_digest(candidate.encode(), request.app.state.token.encode())


def require_token(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> None:
    if credentials is None or not token_matches(request, credentials.credentials):
        raise HTTPException(401, "Open NetScope with the link printed in the terminal.")


def same_origin(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    return origin is not None and urlsplit(origin).netloc == websocket.headers.get("host")
