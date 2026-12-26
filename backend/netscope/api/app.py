"""Puts the backend together: database, sessions, API and the static frontend."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.middleware.trustedhost import TrustedHostMiddleware

from netscope import __version__, discovery
from netscope.agents import AgentBusyError, AgentService, SetupError
from netscope.api import routes, socket
from netscope.api.security import LOCAL_HOSTS, RESPONSE_HEADERS
from netscope.db import Database, Repository
from netscope.packets import CaptureStore
from netscope.redact import Redactor
from netscope.session import SessionBusyError, SessionManager
from netscope.sources import live
from netscope.wireshark import FilterError, Wireshark, WiresharkError

log = logging.getLogger(__name__)

_CLEANUP_EVERY = 3600


def frontend_dir() -> Path:
    """Inside the package when installed, next to `backend/` in a checkout."""
    package = Path(__file__).resolve().parents[1]
    bundled = package / "frontend"
    return bundled if bundled.is_dir() else package.parents[1] / "frontend"


def create_app(data_dir: Path, token: str, env_file: Path = Path(".env")) -> FastAPI:
    database_path = data_dir / "netscope.db"
    database = Database(database_path)
    repository = Repository(database)
    repository.interrupt_unfinished()
    for leftover in data_dir.glob(f"*{routes.UPLOAD_SUFFIX}"):
        leftover.unlink(missing_ok=True)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        cleaner = asyncio.create_task(_clean_regularly(repository, app.state))
        yield
        cleaner.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await cleaner
        await run_in_threadpool(app.state.agents.close)
        await run_in_threadpool(app.state.manager.stop)
        app.state.wireshark.close()
        database.close()

    app = FastAPI(
        title="NetScope API",
        version=__version__,
        description="Local API of the NetScope network analyzer.",
        lifespan=lifespan,
        docs_url=None,  # the documentation is in docs/API.md; Swagger UI needs a CDN
        redoc_url=None,
        openapi_url=None,
    )
    app.state.token = token
    app.state.data_dir = data_dir
    app.state.repository = repository
    app.state.captures = CaptureStore(data_dir / "captures")
    app.state.wireshark = Wireshark()
    app.state.manager = SessionManager(repository, app.state.captures, app.state.wireshark)
    app.state.redactor = Redactor()
    app.state.upload = asyncio.Lock()
    app.state.agents = AgentService(repository, database_path, app.state.redactor, env_file)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.update(RESPONSE_HEADERS)
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL_HOSTS)

    @app.exception_handler(live.CaptureError)
    @app.exception_handler(discovery.DiscoveryError)
    @app.exception_handler(SessionBusyError)
    @app.exception_handler(AgentBusyError)
    @app.exception_handler(SetupError)
    @app.exception_handler(WiresharkError)
    async def explain(_: Request, error: Exception) -> JSONResponse:
        status = 422 if isinstance(error, FilterError) else 409
        return JSONResponse({"detail": str(error)}, status_code=status)

    app.include_router(routes.router)
    app.include_router(socket.router)
    app.mount("/", StaticFiles(directory=frontend_dir(), html=True), name="frontend")
    return app


async def _clean_regularly(repository: Repository, state) -> None:
    while True:
        try:
            await run_in_threadpool(routes.clean_up, repository, state.captures)
            await run_in_threadpool(state.manager.learn_again)
        except Exception:
            log.exception("The hourly clean-up failed")
        await asyncio.sleep(_CLEANUP_EVERY)
