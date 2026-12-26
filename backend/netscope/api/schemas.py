"""Shapes of requests and responses. They validate input and document the API."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import Path
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Mode = Literal["demo", "live", "pcap", "discovery"]
Status = Literal["running", "ready", "finished", "stopped", "error", "interrupted"]
RowId = Annotated[int, Path(ge=1, lt=2**63)]
Mac = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


# -- requests ------------------------------------------------------------------


Keep = Annotated[
    bool, Field(description="Save the packets for inspection. They are deleted automatically.")
]


class StartDemo(Request):
    mode: Literal["demo"]
    keep_packets: Keep = False


class StartLive(Request):
    mode: Literal["live"]
    interface: Annotated[str, StringConstraints(min_length=1, max_length=200)]
    keep_packets: Keep = False


StartSession = Annotated[StartDemo | StartLive, Field(discriminator="mode")]


class Scan(Request):
    interface: Annotated[str, StringConstraints(max_length=200)] = ""


class DeviceLabel(Request):
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=60)]


class AlertReview(Request):
    reviewed: bool


class Settings(Request):
    retention_days: int = Field(
        ge=0, le=3650, description="Delete sessions older than this many days. 0 keeps them."
    )
    packet_hours: int = Field(
        24, ge=1, le=168, description="Delete saved packets after this many hours."
    )


class OpenWireshark(Request):
    filter: Annotated[str, StringConstraints(max_length=500)] = ""


class StartTriage(Request):
    agent: Literal["triage"]


class StartReport(Request):
    agent: Literal["report"]


class StartInvestigation(Request):
    agent: Literal["investigation"]
    device: Annotated[
        str, StringConstraints(pattern=r"^([0-9a-f]{2}(:[0-9a-f]{2}){5}|MAC-[0-9a-f]{6})$")
    ] = Field(description="MAC address, or its stand-in while the privacy mask is on")


class StartChat(Request):
    agent: Literal["chat"]
    question: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


StartAgent = Annotated[
    StartTriage | StartReport | StartInvestigation | StartChat, Field(discriminator="agent")
]


class Approval(Request):
    step: int = Field(description="Number of the step whose text you have seen")


class SocketOptions(Request):
    """Sent by the dashboard over the WebSocket. The first message needs the token."""

    token: str = ""
    window: int = Field(300, ge=60, le=3600)
    privacy: bool = False


# -- responses -----------------------------------------------------------------


class SessionId(BaseModel):
    session_id: int


class Session(BaseModel):
    id: int
    mode: Mode
    source: str
    status: Status
    error: str
    started_at: float
    ended_at: float | None
    first_packet_at: float | None
    last_packet_at: float | None
    packets: int
    bytes: int
    devices: int
    connections: int
    dns_records: int
    alerts: int


class PacketFile(BaseModel):
    """Saved packets of a session, if the user asked for them."""

    kept: bool
    bytes: int
    delete_at: float | None


class PacketSummary(BaseModel):
    number: int
    ts: float
    source: str
    destination: str
    protocol: str
    length: int
    info: str
    transport: Literal["tcp", "udp", ""]
    stream: int | None = Field(description="Number of the conversation, for following it")


class PacketPage(BaseModel):
    items: list[PacketSummary]
    more: bool


class PacketField(BaseModel):
    name: str
    text: str
    pos: int
    size: int
    fields: list[PacketField]


class PacketDetails(BaseModel):
    number: int
    layers: list[PacketField]
    bytes: str = Field(description="Captured bytes as hexadecimal digits")


class ConversationPart(BaseModel):
    side: Literal[0, 1]
    text: str


class Conversation(BaseModel):
    client: str
    server: str
    parts: list[ConversationPart]
    cut: bool = Field(description="Only the beginning is shown")


class ProtocolCount(BaseModel):
    depth: int
    protocol: str
    packets: int
    bytes: int


class ProtocolNote(BaseModel):
    level: Literal["error", "warning", "note"]
    protocol: str
    message: str
    count: int


class ProtocolDetails(BaseModel):
    available: bool
    tree: list[ProtocolCount]
    notes: list[ProtocolNote]


class System(BaseModel):
    """What this computer offers beyond the basics."""

    version: str
    tshark: str = Field(description="Version of TShark, or empty")
    wireshark: bool = Field(description="The Wireshark window can be opened")
    capture: bool = Field(description="Live capture is possible")
    capture_problem: str


class Connection(BaseModel):
    client_ip: str
    server_ip: str
    server_port: int
    transport: str
    service: str
    packets: int
    bytes_sent: int
    bytes_received: int
    first_seen: float
    last_seen: float


class DnsRecord(BaseModel):
    client_ip: str
    name: str
    type: str
    queries: int
    answers: int
    failures: int
    first_seen: float
    last_seen: float


class SessionPage(BaseModel):
    total: int
    items: list[Session]


class ConnectionPage(BaseModel):
    total: int
    items: list[Connection]


class DnsPage(BaseModel):
    total: int
    items: list[DnsRecord]


class Device(BaseModel):
    mac: str
    ips: list[str]
    vendor: str
    hostname: str
    label: str
    role: str
    bytes_sent: int
    bytes_received: int
    first_seen: float
    last_seen: float


class Evidence(BaseModel):
    label: str
    observed: str
    threshold: str


class Alert(BaseModel):
    number: int
    kind: str
    severity: Literal["info", "medium", "high", "critical"]
    title: str
    summary: str
    evidence: list[Evidence]
    why: str
    benign: list[str]
    next_steps: list[str]
    first_seen: float
    last_seen: float
    reviewed: bool


class Interface(BaseModel):
    id: str
    name: str
    recommended: bool = Field(description="Carries the internet connection")
    kind: Literal["wifi", "ethernet", "virtual", "loopback", "other"]
    connected: bool
    ip: str
    bytes_total: int = Field(description="Since the system started; compare two readings")


class ScanTarget(BaseModel):
    network: str


class ScanResult(BaseModel):
    session_id: int
    network: str
    found: int


class Forgotten(BaseModel):
    forgotten: int


class AssistantStatus(BaseModel):
    enabled: bool
    ready: bool
    model: str
    cloud: bool
    problem: str


class AgentRunId(BaseModel):
    run_id: int


class AgentStep(BaseModel):
    number: int
    kind: Literal["lookup", "request", "reply"]
    title: str
    detail: dict
    ts: float


class AgentRun(BaseModel):
    id: int
    session_id: int
    agent: Literal["triage", "investigation", "report", "chat"]
    subject: str
    model: str
    cloud: bool
    masked: bool
    status: Literal["running", "waiting", "done", "failed", "cancelled"]
    answer: str = Field(description="Text, or a JSON array for the triage agent")
    note: str = Field(description="What NetScope found when it checked the answer")
    error: str
    started_at: float
    ended_at: float | None
    steps: list[AgentStep]
