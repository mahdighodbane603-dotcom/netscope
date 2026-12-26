"""REST endpoints. See docs/API.md, which is generated from this file."""

from __future__ import annotations

import re
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi import Path as ApiPath
from fastapi.responses import Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from netscope import __version__, exports, insights, report
from netscope.agents import AgentService
from netscope.api import schemas
from netscope.api.security import require_token
from netscope.compare import compare
from netscope.db import Repository
from netscope.detectors import Rule
from netscope.packets import CaptureStore
from netscope.redact import Redactor
from netscope.session import SessionManager
from netscope.sources import live
from netscope.sources.pcap import looks_like_pcap
from netscope.wireshark import Wireshark

MAX_UPLOAD = 500 * 1024 * 1024
UPLOAD_SUFFIX = ".upload"
MAX_RULES = 100  # each one is checked against every packet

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


def _wireshark(request: Request) -> Wireshark:
    return request.app.state.wireshark


def _captures(request: Request) -> CaptureStore:
    return request.app.state.captures


def _mask(request: Request, privacy: Privacy = False):
    """Returns the function every reading endpoint passes its result through."""
    if not privacy:
        return lambda value: value
    redactor: Redactor = request.app.state.redactor
    redactor.remember(request.app.state.repository.known_names())
    return redactor.apply


def _real(request: Request):
    """Turns stand-ins sent back by a masked page into the real values."""
    return request.app.state.redactor.restore


Privacy = Annotated[bool, Query(description="Replace addresses and names with stand-ins")]
Manager = Annotated[SessionManager, Depends(_manager)]
Repo = Annotated[Repository, Depends(_repository)]
Agents = Annotated[AgentService, Depends(_agents)]
Tool = Annotated[Wireshark, Depends(_wireshark)]
Captures = Annotated[CaptureStore, Depends(_captures)]
Mask = Annotated[Any, Depends(_mask)]
Real = Annotated[Any, Depends(_real)]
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
        session_id = manager.start_live(body.interface, body.keep_packets)
    else:
        session_id = manager.start_demo(keep_packets=body.keep_packets)
    return schemas.SessionId(session_id=session_id)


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
    request: Request,
    manager: Manager,
    name: Annotated[str, Query(max_length=255)] = "capture",
    keep_packets: bool = False,
) -> schemas.SessionId:
    """Analyses a capture file sent as the raw request body.

    The type is checked on the first bytes, before the rest is accepted. The
    file is deleted as soon as it has been read, unless `keep_packets` is set.
    """
    if int(request.headers.get("content-length") or 0) > MAX_UPLOAD:
        raise HTTPException(413, "The file is larger than 500 MB.")
    if request.app.state.upload.locked():  # one at a time, so the disk limit holds
        raise HTTPException(409, "Another file is still being opened. Wait for it to finish.")
    async with request.app.state.upload:
        path = await _store(request)
    safe_name = re.sub(r"[^\w .()-]", "_", name)[:100]
    session_id = await run_in_threadpool(manager.start_pcap, path, safe_name, keep_packets)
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
    session: ExistingSession, number: int, body: schemas.AlertChange, manager: Manager
) -> None:
    """Marks an alert as reviewed, open, or a false alarm that should not come back."""
    if not (0 < number < 2**63 and manager.judge_alert(session["id"], number, **dict(body))):
        raise HTTPException(404, "Unknown alert.")


@router.post("/sessions/{session_id}/alerts/{number}/mute", status_code=204, tags=["Alerts"])
def mute_alert(
    session: ExistingSession, number: schemas.RowId, body: schemas.Mute, manager: Manager
) -> None:
    """Keeps recording the same activity, or every alert of this kind, without reporting it."""
    if not manager.mute_alert(session["id"], number, body.hours, body.scope == "kind"):
        raise HTTPException(404, "Unknown alert.")


# -- insights ------------------------------------------------------------------


@router.get("/sessions/{session_id}/health", tags=["Insights"])
def read_health(session: ExistingSession, repository: Repo, mask: Mask) -> schemas.Health | None:
    """The health score with its reasons, or null if there was no traffic."""
    return mask(insights.session_health(repository, session))


@router.get("/sessions/{session_id}/tls", tags=["Insights"])
def list_tls_records(
    session: ExistingSession,
    repository: Repo,
    mask: Mask,
    search: Search = "",
    sort: Literal["connections", "oldest", "recent"] = "connections",
    limit: Limit = 50,
    offset: Offset = 0,
) -> schemas.TlsPage:
    """Encrypted connections by server name, from the readable greeting."""
    total, items = repository.tls_records(
        session["id"], search=search, sort=sort, limit=limit, offset=offset
    )
    return mask({"total": total, "items": items})


@router.get("/sessions/{session_id}/encryption", tags=["Insights"])
def read_encryption(session: ExistingSession, repository: Repo, mask: Mask) -> schemas.Encryption:
    """TLS versions, services without encryption, and who could read the DNS lookups."""
    return mask(insights.encryption(repository, session["id"]))


@router.get("/sessions/{session_id}/destinations", tags=["Insights"])
def read_destinations(
    session: ExistingSession, repository: Repo, mask: Mask
) -> schemas.Destinations:
    """Internet traffic by the country an address is registered in. Looked up offline."""
    return mask(insights.destinations(repository, session))


@router.get("/sessions/{session_id}/devices/{mac}", tags=["Insights"])
def read_device(
    session: ExistingSession, mac: schemas.Mac, manager: Manager, mask: Mask, real: Real
) -> schemas.DeviceProfile:
    """One device: activity over time, services, contacts and what is normal for it."""
    profile = manager.device_profile(session, real(mac))
    if profile is None:
        raise HTTPException(404, "This device is not part of the session.")
    return mask(profile)


@router.get("/comparison", tags=["Insights"])
def compare_sessions(
    before: Annotated[int, Query(ge=1, lt=2**63)],
    after: Annotated[int, Query(ge=1, lt=2**63)],
    repository: Repo,
    mask: Mask,
) -> schemas.Comparison:
    """What is new and what is gone between two stored sessions."""
    sessions = [_existing_session(number, repository) for number in (before, after)]
    return mask(compare(repository, *sessions))


# -- export --------------------------------------------------------------------


def _download(content, kind: str, name: str) -> Response:
    headers = {"Content-Disposition": f'attachment; filename="{name}"'}
    if isinstance(content, bytes):
        return Response(content, media_type=kind, headers=headers)
    return StreamingResponse(content, media_type=kind, headers=headers)


@router.get("/sessions/{session_id}/export/{what}.csv", tags=["Export"])
def export_csv(
    session: ExistingSession,
    what: Literal["connections", "dns", "tls", "devices", "alerts"],
    repository: Repo,
    mask: Mask,
) -> Response:
    """One table as CSV. Text that a spreadsheet would run as a formula is defused."""
    rows = exports.rows_of(repository, session["id"], what)
    lines = exports.csv_lines(rows, what, mask)
    return _download(lines, "text/csv; charset=utf-8", f"netscope-{session['id']}-{what}.csv")


@router.get("/sessions/{session_id}/export.json", tags=["Export"])
def export_json(session: ExistingSession, repository: Repo, mask: Mask) -> Response:
    """The whole session as one JSON file."""
    health = insights.session_health(repository, session)
    parts = exports.json_parts(repository, session, health, mask)
    return _download(parts, "application/json", f"netscope-{session['id']}.json")


@router.get("/sessions/{session_id}/report.pdf", tags=["Export"])
def export_report(session: ExistingSession, repository: Repo, mask: Mask) -> Response:
    """A summary to read or hand on: score, alerts, traffic, devices and encryption."""
    number = session["id"]
    services = repository.services(number)  # service names are no secret, but keys stay unmasked
    data = mask(
        {
            "session": session,
            "health": insights.session_health(repository, session),
            "alerts": repository.alerts(number),
            "devices": repository.session_devices(number),
            "services": services,
            "places": insights.destinations(repository, session),
            "encryption": insights.encryption(repository, number),
        }
    )
    return _download(report.build(data), "application/pdf", f"netscope-{number}-report.pdf")


# -- packets -------------------------------------------------------------------


def _packet_file(session: ExistingSession, captures: Captures, privacy: Privacy = False) -> Path:
    if privacy:
        # Contents cannot be masked reliably, so they are not shown at all.
        raise HTTPException(409, "Turn off the privacy mask to look inside packets.")
    path = captures.path(session["id"])
    if path is None:
        raise HTTPException(404, "The packets of this session were not kept.")
    return path


PacketPath = Annotated[Path, Depends(_packet_file)]
Filter = Annotated[str, Query(max_length=500, description="A Wireshark display filter")]


@router.get("/system", tags=["Packets"])
def read_system(wireshark: Tool, refresh: bool = False) -> schemas.System:
    """Whether live capture and Wireshark are available on this computer."""
    if refresh:
        wireshark.look_again()
    problem = live.capture_problem()
    return schemas.System(
        version=__version__, tshark=wireshark.version, wireshark=wireshark.gui is not None,
        capture=not problem, capture_problem=problem,
    )  # fmt: skip


@router.get("/sessions/{session_id}/packet-file", tags=["Packets"])
def read_packet_file(
    session: ExistingSession, captures: Captures, repository: Repo
) -> schemas.PacketFile:
    """Whether the packets were kept, and when they will be deleted."""
    path = captures.path(session["id"])
    if path is None:
        return schemas.PacketFile(kept=False, bytes=0, delete_at=None)
    file, hours = path.stat(), repository.settings()["packet_hours"]
    return schemas.PacketFile(kept=True, bytes=file.st_size, delete_at=file.st_mtime + hours * 3600)


@router.delete("/sessions/{session_id}/packet-file", status_code=204, tags=["Packets"])
def delete_packet_file(session: ExistingSession, manager: Manager, captures: Captures) -> None:
    """Deletes the saved packets now. The results of the session stay."""
    current = manager.session
    if current and current.id == session["id"] and current.status == "running":
        raise HTTPException(409, "Stop the capture first; it is still saving packets.")
    if captures.path(session["id"]) and not captures.delete(session["id"]):
        raise HTTPException(409, "The file is open in another program. Close it and try again.")


@router.get("/sessions/{session_id}/packets", tags=["Packets"])
def list_packets(
    path: PacketPath, wireshark: Tool, filter: Filter = "", limit: Limit = 100, offset: Offset = 0
) -> schemas.PacketPage:
    """Saved packets in order, as TShark describes them. Needs Wireshark."""
    items, more = wireshark.packets(path, filter, offset, limit)
    return schemas.PacketPage(items=items, more=more)


@router.get("/sessions/{session_id}/packets/{number}", tags=["Packets"])
def read_packet(
    path: PacketPath, number: Annotated[int, ApiPath(ge=1, le=2**31)], wireshark: Tool
) -> schemas.PacketDetails:
    """One packet, layer by layer, with its bytes."""
    return schemas.PacketDetails(**wireshark.packet(path, number))


@router.get("/sessions/{session_id}/conversations/{transport}/{stream}", tags=["Packets"])
def read_conversation(
    path: PacketPath,
    transport: Literal["tcp", "udp"],
    stream: Annotated[int, ApiPath(ge=0, le=2**31)],
    wireshark: Tool,
) -> schemas.Conversation:
    """What both sides of one conversation sent, in order, up to 200 KB."""
    return schemas.Conversation(**wireshark.conversation(path, transport, stream))


@router.get("/sessions/{session_id}/protocols", tags=["Packets"])
def read_protocols(
    session: ExistingSession, manager: Manager, mask: Mask
) -> schemas.ProtocolDetails:
    """TShark's protocol overview and remarks. Contains no packet contents."""
    details = manager.protocols(session["id"])
    empty = {"tree": [], "notes": []}
    return mask({"available": details is not None, **(details or empty)})


@router.post("/sessions/{session_id}/wireshark", status_code=204, tags=["Packets"])
def open_in_wireshark(path: PacketPath, body: schemas.OpenWireshark, wireshark: Tool) -> None:
    """Opens the saved packets in the Wireshark window on this computer."""
    wireshark.open(path, body.filter)


# -- devices -------------------------------------------------------------------


@router.put("/devices/{mac}", status_code=204, tags=["Devices"])
def change_device(
    mac: schemas.Mac, body: schemas.DeviceChange, manager: Manager, real: Real
) -> None:
    """Gives a device your own name, or marks it as trusted. An empty label removes the name."""
    if not manager.change_device(real(mac), body.model_dump(exclude_none=True)):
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


# -- rules and muted alerts ----------------------------------------------------


@router.get("/rules", tags=["Alerts"])
def list_rules(repository: Repo, mask: Mask) -> list[schemas.Rule]:
    """Your own alert rules."""
    return [schemas.Rule(**{**mask(asdict(r)), "name": r.name}) for r in repository.rules()]


@router.post("/rules", status_code=201, tags=["Alerts"])
def add_rule(
    body: schemas.RuleBody, manager: Manager, repository: Repo, real: Real
) -> schemas.RuleId:
    """Adds a rule. It applies at once, also to the capture that is running."""
    if len(repository.rules()) >= MAX_RULES:
        raise HTTPException(409, f"There can be {MAX_RULES} rules at most.")
    number = repository.save_rule(_rule(0, body, real))
    manager.apply_rules()
    return schemas.RuleId(id=number)


@router.put("/rules/{rule_id}", status_code=204, tags=["Alerts"])
def change_rule(
    rule_id: schemas.RowId, body: schemas.RuleBody, manager: Manager, repository: Repo, real: Real
) -> None:
    if not repository.save_rule(_rule(rule_id, body, real)):
        raise HTTPException(404, "Unknown rule.")
    manager.apply_rules()


@router.delete("/rules/{rule_id}", status_code=204, tags=["Alerts"])
def delete_rule(rule_id: schemas.RowId, manager: Manager, repository: Repo) -> None:
    if not repository.delete_rule(rule_id):
        raise HTTPException(404, "Unknown rule.")
    manager.apply_rules()


def _rule(number: int, body: schemas.RuleBody, real) -> Rule:
    return Rule(id=number, **{**body.model_dump(), "device": real(body.device)})


@router.get("/mutes", tags=["Alerts"])
def list_mutes(repository: Repo, mask: Mask) -> list[schemas.MutedAlert]:
    """What is muted at the moment, including false alarms."""
    return mask(repository.mutes())


@router.delete("/mutes/{mute_id}", status_code=204, tags=["Alerts"])
def unmute(mute_id: schemas.RowId, manager: Manager) -> None:
    """Reports this activity again."""
    if not manager.unmute(mute_id=mute_id):
        raise HTTPException(404, "Unknown entry.")


@router.get("/feedback", tags=["Alerts"])
def read_feedback(repository: Repo) -> list[schemas.KindFeedback]:
    """How often each kind of alert was marked as a false alarm. Demo alerts do not count."""
    return repository.feedback()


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
    return schemas.Settings(**repository.settings())


@router.put("/settings", tags=["Settings"])
def change_settings(
    body: schemas.Settings, repository: Repo, captures: Captures
) -> schemas.Settings:
    """Saves the settings and deletes data that is now too old."""
    repository.change_settings(body.model_dump(exclude_unset=True))
    clean_up(repository, captures)
    return schemas.Settings(**repository.settings())


def clean_up(repository: Repository, captures: CaptureStore) -> None:
    repository.delete_old_data()
    captures.delete_old(repository.settings()["packet_hours"], repository.session_ids())
