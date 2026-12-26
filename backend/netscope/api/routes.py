"""REST endpoints. See docs/API.md, which is generated from this file."""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from starlette.concurrency import run_in_threadpool

from netscope.agents import AgentService
from netscope.api import schemas
from netscope.api.security import require_token
from netscope.db import Repository
from netscope.redact import Redactor
from netscope.session import SessionManager
from netscope.sources import live
from netscope.sources.pcap import looks_like_pcap

MAX_UPLOAD = 500 * 1024 * 1024
UPLOAD_SUFFIX = ".upload"

router = APIRouter(
    prefix="/api",
    dependencies=[Depends(require_token)],
    responses={401: {"description": "Missing or wrong token"}},
)


def _manager(request: Request) -> SessionManager:
    return request.app.state.manager


def _repository(request: Request) -> Repository:
    return request.app.state.repository


def _agents(request: Request) -> AgentService:
    return request.app.state.agents


def _mask(request: Request, privacy: Privacy = False):
    """Returns the function every reading endpoint passes its result through."""
    redactor: Redactor = request.app.state.redactor
    return redactor.apply if privacy else lambda value: value


Privacy = Annotated[bool, Query(description="Replace addresses and names with stand-ins")]
Manager = Annotated[SessionManager, Depends(_manager)]
Repo = Annotated[Repository, Depends(_repository)]
Agents = Annotated[AgentService, Depends(_agents)]
Mask = Annotated[Any, Depends(_mask)]
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0, le=10_000_000)]
Search = Annotated[str, Query(max_length=100)]


def _existing_session(session_id: int, repository: Repo) -> dict:
    session = repository.session(session_id) if 0 < session_id < 2**63 else None
    if session is None:
        raise HTTPException(404, "Unknown session.")
    return session


ExistingSession = Annotated[dict, Depends(_existing_session)]


# -- current session -----------------------------------------------------------


@router.get("/state", tags=["Live view"])
def read_state(
    manager: Manager, mask: Mask, window: Annotated[int, Query(ge=60, le=3600)] = 300
) -> dict:
    """The full dashboard state of the current session, as also sent over the WebSocket."""
    return mask(manager.snapshot(window))


@router.get("/interfaces", tags=["Live view"])
def list_interfaces(mask: Mask, refresh: bool = False) -> list[schemas.Interface]:
    """Network interfaces that can be captured, with traffic counters from the system.

    `refresh` looks again for adapters that were connected in the meantime.
    """
    if refresh:
        live.refresh_interfaces()
    return [
        schemas.Interface(
            id=i.id, name=i.name, recommended=i.recommended, kind=i.kind,
            connected=i.connected, ip=mask(i.ip), bytes_total=i.bytes_total,
        )
        for i in live.list_interfaces()
    ]  # fmt: skip


# -- sessions ------------------------------------------------------------------


@router.get("/sessions", tags=["Sessions"])
def list_sessions(
    repository: Repo, mask: Mask, limit: Limit = 50, offset: Offset = 0
) -> schemas.SessionPage:
    """Stored sessions, newest first."""
    total, items = repository.sessions(limit, offset)
    return mask({"total": total, "items": items})


@router.post("/sessions", status_code=201, tags=["Sessions"])
def start_session(body: schemas.StartSession, manager: Manager) -> schemas.SessionId:
    """Starts demo mode or a live capture. Ends the current session."""
    if isinstance(body, schemas.StartLive):
        return schemas.SessionId(session_id=manager.start_live(body.interface))
    return schemas.SessionId(session_id=manager.start_demo())


@router.post(
    "/sessions/pcap",
    status_code=201,
    tags=["Sessions"],
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/octet-stream": {"schema": {"format": "binary"}}},
        }
    },
    responses={
        413: {"description": "Larger than 500 MB"},
        415: {"description": "Not a PCAP or PCAPNG file"},
    },
)
async def import_pcap(
    request: Request, manager: Manager, name: Annotated[str, Query(max_length=255)] = "capture"
) -> schemas.SessionId:
    """Analyses a capture file sent as the raw request body.

    The type is checked on the first bytes, before the rest is accepted. The
    file is deleted as soon as it has been read.
    """
    if int(request.headers.get("content-length") or 0) > MAX_UPLOAD:
        raise HTTPException(413, "The file is larger than 500 MB.")
    if request.app.state.upload.locked():  # one at a time, so the disk limit holds
        raise HTTPException(409, "Another file is still being opened. Wait for it to finish.")
    async with request.app.state.upload:
        path = await _store(request)
    safe_name = re.sub(r"[^\w .()-]", "_", name)[:100]
    session_id = await run_in_threadpool(manager.start_pcap, path, safe_name)
    return schemas.SessionId(session_id=session_id)


async def _store(request: Request) -> Path:
    with tempfile.NamedTemporaryFile(
        dir=request.app.state.data_dir, suffix=UPLOAD_SUFFIX, delete=False
    ) as file:
        path = Path(file.name)
        try:
            await _receive(request, file)
        except BaseException:
            file.close()
            path.unlink(missing_ok=True)
            raise
    return path


async def _receive(request: Request, file) -> None:
    start, size = b"", 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_UPLOAD:
            raise HTTPException(413, "The file is larger than 500 MB.")
        if len(start) < 4:
            start += chunk[:4]
            if len(start) >= 4 and not looks_like_pcap(start):
                raise HTTPException(415, "This is not a PCAP or PCAPNG file.")
        await run_in_threadpool(file.write, chunk)
    if len(start) < 4:
        raise HTTPException(415, "This is not a PCAP or PCAPNG file.")


@router.post("/sessions/current/stop", status_code=204, tags=["Sessions"])
def stop_session(manager: Manager) -> None:
    """Stops the current session. Its results stay available."""
    manager.stop()


@router.get("/sessions/{session_id}", tags=["Sessions"])
def read_session(session: ExistingSession, mask: Mask) -> schemas.Session:
    return mask(session)


@router.delete("/sessions/{session_id}", status_code=204, tags=["Sessions"])
def delete_session(session: ExistingSession, manager: Manager, agents: Agents) -> None:
    """Deletes a session and everything recorded in it."""
    agents.forget_session(session["id"])
    manager.delete_session(session["id"])


@router.get("/sessions/{session_id}/connections", tags=["Sessions"])
def list_connections(
    session: ExistingSession,
    repository: Repo,
    mask: Mask,
    search: Search = "",
    sort: Literal["bytes", "packets", "recent"] = "bytes",
    limit: Limit = 50,
    offset: Offset = 0,
) -> schemas.ConnectionPage:
    """Who talked to whom. `search` matches addresses, the service or an exact port."""
    total, items = repository.connections(
        session["id"], search=search, sort=sort, limit=limit, offset=offset
    )
    return mask({"total": total, "items": items})


@router.get("/sessions/{session_id}/dns", tags=["Sessions"])
def list_dns_records(
    session: ExistingSession,
    repository: Repo,
    mask: Mask,
    search: Search = "",
    sort: Literal["queries", "failures", "recent"] = "queries",
    limit: Limit = 50,
    offset: Offset = 0,
) -> schemas.DnsPage:
    """Names looked up. `search` matches the name or the client address."""
    total, items = repository.dns_records(
        session["id"], search=search, sort=sort, limit=limit, offset=offset
    )
    return mask({"total": total, "items": items})


@router.get("/sessions/{session_id}/devices", tags=["Sessions"])
def list_session_devices(
    session: ExistingSession, repository: Repo, mask: Mask
) -> list[schemas.Device]:
    return mask(repository.session_devices(session["id"]))


@router.get("/sessions/{session_id}/alerts", tags=["Sessions"])
def list_alerts(session: ExistingSession, repository: Repo, mask: Mask) -> list[schemas.Alert]:
    return mask(repository.alerts(session["id"]))


@router.put("/sessions/{session_id}/alerts/{number}", status_code=204, tags=["Sessions"])
def review_alert(
    session: ExistingSession, number: int, body: schemas.AlertReview, manager: Manager
) -> None:
    """Marks an alert as reviewed or open."""
    if not (0 < number < 2**63 and manager.review_alert(session["id"], number, body.reviewed)):
        raise HTTPException(404, "Unknown alert.")


# -- devices -------------------------------------------------------------------


@router.put("/devices/{mac}", status_code=204, tags=["Devices"])
def rename_device(mac: schemas.Mac, body: schemas.DeviceLabel, manager: Manager) -> None:
    """Gives a device your own name. An empty label removes it."""
    if not manager.rename_device(mac, body.label):
        raise HTTPException(404, "Unknown device.")


@router.delete("/devices", tags=["Devices"])
def forget_devices(manager: Manager) -> schemas.Forgotten:
    """Empties the list of known devices, for example after moving to another network."""
    return schemas.Forgotten(forgotten=manager.forget_devices())


@router.get("/discovery", tags=["Devices"])
def read_scan_target(
    manager: Manager, interface: Annotated[str, Query(max_length=200)] = ""
) -> schemas.ScanTarget:
    """The address range a scan would cover: the private subnet of one adapter, 254 at most."""
    return schemas.ScanTarget(network=str(manager.scan_target(interface).network))


@router.post("/discovery", tags=["Devices"])
def scan_network(manager: Manager, body: schemas.Scan | None = None) -> schemas.ScanResult:
    """Pings the local subnet once and adds every device found."""
    return schemas.ScanResult(**manager.scan_network(body.interface if body else ""))


# -- assistant -----------------------------------------------------------------


@router.get("/assistant", tags=["Assistant"])
def read_assistant(agents: Agents) -> schemas.AssistantStatus:
    """Whether AI is set up in `.env`, and whether the model runs here or in the cloud."""
    return agents.status()


@router.get("/sessions/{session_id}/agent-runs", tags=["Assistant"])
def list_agent_runs(
    session: ExistingSession, repository: Repo, privacy: Privacy = False
) -> list[schemas.AgentRun]:
    """The newest 20 runs with every step. With `privacy`, only runs that never saw real names."""
    return repository.agent_runs(session["id"], masked_only=privacy)


@router.post("/sessions/{session_id}/agent-runs", status_code=201, tags=["Assistant"])
def start_agent(
    session: ExistingSession,
    body: schemas.StartAgent,
    manager: Manager,
    agents: Agents,
    request: Request,
    privacy: Privacy = False,
) -> schemas.AgentRunId:
    """Starts an agent. With `privacy`, the model only gets stand-ins for names and addresses."""
    subject = getattr(body, "question", "")
    if isinstance(body, schemas.StartInvestigation):
        subject = request.app.state.redactor.restore(body.device)
    current = manager.session
    if current and current.id == session["id"]:
        current.save()  # the agent reads the database, which is a few seconds behind
    return schemas.AgentRunId(run_id=agents.start(session["id"], body.agent, subject, privacy))


@router.get("/agent-runs/{run_id}", tags=["Assistant"])
def read_agent_run(
    run_id: schemas.RowId, repository: Repo, privacy: Privacy = False
) -> schemas.AgentRun:
    run = repository.agent_run(run_id)
    if run is None or (privacy and not run["masked"]):
        raise HTTPException(404, "Unknown run.")
    return run


@router.post("/agent-runs/{run_id}/approval", status_code=204, tags=["Assistant"])
def approve_request(run_id: schemas.RowId, body: schemas.Approval, agents: Agents) -> None:
    """Lets the text of one step go to the cloud model. Every request needs its own approval."""
    if not agents.approve(run_id, body.step):
        raise HTTPException(409, "This step is not waiting for approval.")


@router.post("/agent-runs/{run_id}/cancel", status_code=204, tags=["Assistant"])
def cancel_run(run_id: schemas.RowId, agents: Agents) -> None:
    """Stops a run. Nothing more is sent."""
    agents.cancel(run_id)


# -- settings ------------------------------------------------------------------


@router.get("/settings", tags=["Settings"])
def read_settings(repository: Repo) -> schemas.Settings:
    return schemas.Settings(retention_days=repository.retention_days())


@router.put("/settings", tags=["Settings"])
def change_settings(body: schemas.Settings, repository: Repo) -> schemas.Settings:
    """Saves the settings and deletes data that is now too old."""
    repository.set_retention_days(body.retention_days)
    repository.delete_old_data()
    return body
