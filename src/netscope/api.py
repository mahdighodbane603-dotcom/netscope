"""HTTP interface: a small JSON API plus the static dashboard.

The dashboard shows private data, so it is guarded against other websites open
in the same browser: only local host names are accepted (DNS rebinding) and
every change needs a custom header, which browsers do not let other sites send
without permission (CSRF).
"""

from __future__ import annotations

import re
import tempfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, StringConstraints
from starlette.middleware.trustedhost import TrustedHostMiddleware

from netscope import __version__, discovery
from netscope.redact import Redactor
from netscope.session import SessionManager
from netscope.sources import live
from netscope.store import DeviceStore

MAX_UPLOAD = 500 * 1024 * 1024
_STATIC = Path(__file__).parent / "static"
_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class LiveRequest(BaseModel):
    interface: str


class LabelRequest(BaseModel):
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=60)]


class ReviewRequest(BaseModel):
    reviewed: bool


def create_app(data_dir: Path) -> FastAPI:
    store = DeviceStore(data_dir / "devices.db")
    manager = SessionManager(store)
    redactor = Redactor()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        manager.stop()
        store.close()

    app = FastAPI(title="NetScope", version=__version__, lifespan=lifespan, docs_url=None,
                  redoc_url=None, openapi_url=None)  # fmt: skip
    app.state.manager = manager

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if request.method not in ("GET", "HEAD") and "x-netscope" not in request.headers:
            return JSONResponse({"detail": "Missing X-NetScope header."}, status_code=403)
        response = await call_next(request)
        response.headers.update(_HEADERS)
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.exception_handler(live.CaptureError)
    @app.exception_handler(discovery.DiscoveryError)
    async def user_error(_: Request, error: Exception) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, status_code=409)

    @app.get("/api/state")
    def state(window: Annotated[int, Query(ge=60, le=3600)] = 300, privacy: bool = False) -> dict:
        snapshot = manager.snapshot(window)
        return redactor.apply(snapshot) if privacy else snapshot

    @app.get("/api/interfaces")
    def interfaces() -> list[dict]:
        return [
            {"id": i.id, "name": i.name, "recommended": i.recommended}
            for i in live.list_interfaces()
        ]

    @app.post("/api/demo", status_code=202)
    def start_demo() -> None:
        manager.start_demo()

    @app.post("/api/live", status_code=202)
    def start_live(body: LiveRequest) -> None:
        manager.start_live(body.interface)

    @app.post("/api/pcap", status_code=202)
    async def start_pcap(request: Request, name: str = "capture") -> None:
        """The file is the request body, so it can be streamed and size-limited."""
        with tempfile.NamedTemporaryFile(dir=data_dir, suffix=".upload", delete=False) as file:
            path, size = Path(file.name), 0
            try:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        raise HTTPException(413, "The file is larger than 500 MB.")
                    file.write(chunk)
                if size == 0:
                    raise HTTPException(400, "The file is empty.")
            except BaseException:
                file.close()
                path.unlink(missing_ok=True)
                raise
        manager.start_pcap(path, re.sub(r"[^\w .()-]", "_", name)[:100])

    @app.post("/api/stop")
    def stop() -> None:
        manager.stop()

    @app.get("/api/discovery")
    def discovery_target() -> dict:
        return {"network": str(discovery.current_target().network)}

    @app.post("/api/discovery")
    def discover() -> dict:
        return manager.scan_network()

    @app.put("/api/devices/{mac}")
    def rename(mac: str, body: LabelRequest) -> None:
        if not manager.rename_device(mac, body.label):
            raise HTTPException(404, "Unknown device.")

    @app.delete("/api/devices")
    def forget() -> None:
        manager.forget_devices()

    @app.put("/api/alerts/{alert_id}")
    def review(alert_id: int, body: ReviewRequest) -> None:
        if not manager.review_alert(alert_id, body.reviewed):
            raise HTTPException(404, "Unknown alert.")

    app.mount("/", StaticFiles(directory=_STATIC, html=True), name="static")
    return app
