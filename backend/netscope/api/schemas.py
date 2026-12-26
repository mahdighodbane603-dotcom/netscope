"""Shapes of requests and responses. They validate input and document the API."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Mode = Literal["demo", "live", "pcap", "discovery"]
Status = Literal["running", "ready", "finished", "stopped", "error", "interrupted"]
Mac = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")]


class Request(BaseModel):
    model_config = ConfigDict(extra="forbid")


# -- requests ------------------------------------------------------------------


class StartDemo(Request):
    mode: Literal["demo"]


class StartLive(Request):
    mode: Literal["live"]
    interface: Annotated[str, StringConstraints(min_length=1, max_length=200)]


StartSession = Annotated[StartDemo | StartLive, Field(discriminator="mode")]


class DeviceLabel(Request):
    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=60)]


class AlertReview(Request):
    reviewed: bool


class Settings(Request):
    retention_days: int = Field(
        ge=0, le=3650, description="Delete sessions older than this many days. 0 keeps them."
    )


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
    recommended: bool


class ScanTarget(BaseModel):
    network: str


class ScanResult(BaseModel):
    session_id: int
    network: str
    found: int


class Forgotten(BaseModel):
    forgotten: int
