"""Shapes of requests and responses. They validate input and document the API."""

from __future__ import annotations

import ipaddress
import math
import re
from typing import Annotated, Literal

from fastapi import Path
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Mode = Literal["demo", "live", "pcap", "discovery"]
Status = Literal["running", "ready", "finished", "stopped", "error", "interrupted"]
RowId = Annotated[int, Path(ge=1, lt=2**63)]
_MAC = r"[0-9a-f]{2}(:[0-9a-f]{2}){5}|MAC-[0-9a-f]{6}"
# MAC address, or its stand-in while the privacy mask is on
Mac = Annotated[str, StringConstraints(pattern=rf"^({_MAC})$")]
Severity = Literal["info", "medium", "high", "critical"]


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


class DeviceChange(Request):
    """Fields that are left out stay as they are."""

    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=60)] | None = None
    trusted: bool | None = None


class AlertChange(Request):
    """Fields that are left out stay as they are."""

    reviewed: bool | None = None
    false_alarm: bool | None = Field(
        None, description="Also marks the alert as reviewed and mutes the same activity"
    )


class Mute(Request):
    scope: Literal["this", "kind"] = Field(
        description="this = the same activity again; kind = every alert of this kind"
    )
    hours: int | None = Field(ge=1, le=24 * 365, description="null mutes without an end")


_DOMAIN = re.compile(r"(?=.{1,253}$)[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+")


class RuleBody(Request):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    kind: Literal["contact", "domain", "port", "volume"] = Field(
        description="contact: address or network. domain: a name and everything below it. "
        "port: such as 22 or 53/udp. volume: megabytes within an hour."
    )
    value: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]
    device: Annotated[str, StringConstraints(pattern=rf"^({_MAC}|)$")] = Field(
        "", description="Only this MAC address; empty for every device"
    )
    from_hour: int | None = Field(None, ge=0, le=23, description="Local time, with to_hour")
    to_hour: int | None = Field(None, ge=0, le=23)
    severity: Severity = "medium"
    enabled: bool = True

    @model_validator(mode="after")
    def _check(self) -> RuleBody:
        self.value = getattr(self, f"_{self.kind}")(self.value)
        if (self.from_hour is None) != (self.to_hour is None):
            raise ValueError("Give both hours or none.")
        if self.from_hour is not None and self.from_hour == self.to_hour:
            raise ValueError("The two hours must be different.")
        return self

    @staticmethod
    def _contact(value: str) -> str:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise ValueError("This is not an address like 203.0.113.5 or 203.0.113.0/24.") from None
        single = network.num_addresses == 1
        return str(network.network_address if single else network)

    @staticmethod
    def _domain(value: str) -> str:
        value = value.lower().strip(".").removeprefix("*.")
        if not _DOMAIN.fullmatch(value):
            raise ValueError("This is not a name like example.com.")
        return value

    @staticmethod
    def _port(value: str) -> str:
        found = re.fullmatch(r"(\d{1,5})(/tcp|/udp)?", value.lower().replace(" ", ""))
        if not found or not 1 <= int(found[1]) <= 65535:
            raise ValueError("This is not a port like 22 or 53/udp.")
        return found[0]

    @staticmethod
    def _volume(value: str) -> str:
        try:
            amount = float(value)
        except ValueError:
            amount = math.nan
        if not 1 <= amount <= 1e7:
            raise ValueError("Give the megabytes an hour as a number from 1.")
        return f"{amount:g}" if amount < 1e5 else str(round(amount))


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
    device: Mac = Field(description="MAC address, or its stand-in while the privacy mask is on")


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
    server_name: str = Field(description="Name it was looked up or greeted by, if known")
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


class TlsRecord(BaseModel):
    client_ip: str
    server_ip: str
    server_port: int
    name: str = Field(description="Asked for by the client; empty if hidden or not seen")
    version: int = Field(description="Oldest version a server chose, e.g. 772 for TLS 1.3")
    connections: int
    first_seen: float
    last_seen: float


class TlsPage(BaseModel):
    total: int
    items: list[TlsRecord]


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
    trusted: bool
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
    severity: Severity
    title: str
    summary: str
    evidence: list[Evidence]
    why: str
    benign: list[str]
    next_steps: list[str]
    first_seen: float
    last_seen: float
    reviewed: bool
    muted: bool
    verdict: Literal["", "false_alarm"]


class Reason(BaseModel):
    points: int
    title: str
    detail: str
    page: str = Field(description="Page of the dashboard that shows more")


class Health(BaseModel):
    score: int = Field(description="100 minus the points of every reason, at least 0")
    level: Literal["good", "fair", "attention", "risk"]
    lost: list[Reason]
    fine: list[str]


class MutedAlert(BaseModel):
    id: int
    key: str
    title: str
    until: float | None
    demo: bool
    created_at: float


class KindFeedback(BaseModel):
    kind: str
    alerts: int
    false_alarms: int


class Rule(BaseModel):
    id: int
    name: str
    kind: str
    value: str
    device: str
    from_hour: int | None
    to_hour: int | None
    severity: Severity
    enabled: bool


class RuleId(BaseModel):
    id: int


class Activity(BaseModel):
    start: int
    bytes_sent: int
    bytes_received: int


class ServiceUse(BaseModel):
    service: str
    bytes: int
    first_seen: float
    last_seen: float


class Lookup(BaseModel):
    name: str
    queries: int
    failures: int


class Baseline(BaseModel):
    """What NetScope learned about a device from earlier captures."""

    ready: bool = Field(description="Enough was seen to report unusual behaviour")
    steps: int = Field(description="Five-minute steps with activity")
    days: int
    typical: float = Field(description="Bytes in a usual step")
    busy: float = Field(description="Bytes exceeded in only one of twenty steps")
    services: list[str]


class HourTotal(BaseModel):
    start: int
    bytes: int


class DeviceProfile(BaseModel):
    device: Device
    activity: list[Activity] = Field(description="This session, in steps of five minutes")
    services: list[ServiceUse]
    connections: list[Connection]
    lookups: list[Lookup]
    baseline: Baseline | None
    hours: list[HourTotal] = Field(description="Traffic per hour in the last weeks")
    history: Literal["real", "invented", "none"]


class TlsVersion(BaseModel):
    version: str
    outdated: bool
    connections: int


class TlsSummary(BaseModel):
    connections: int
    unnamed: int
    versions: list[TlsVersion]


class ReadableService(BaseModel):
    service: str
    bytes: int
    why: str


class EncryptedDns(BaseModel):
    client_ip: str
    server_ip: str
    server_name: str
    service: str
    bytes: int
    provider: str


class DnsPrivacy(BaseModel):
    queries: int = Field(description="Lookups anyone on the way could read")
    clients: int
    encrypted: list[EncryptedDns]


class Encryption(BaseModel):
    tls: TlsSummary
    quic_bytes: int
    readable: list[ReadableService]
    dns: DnsPrivacy


class RemoteHost(BaseModel):
    ip: str
    name: str
    services: str
    bytes_sent: int
    bytes_received: int


class Place(BaseModel):
    code: str
    country: str
    longitude: float
    latitude: float
    hosts: int
    bytes_sent: int
    bytes_received: int
    top: list[RemoteHost]


class Unplaced(BaseModel):
    hosts: int
    bytes: int


class Destinations(BaseModel):
    invented: bool = Field(description="The demo uses made-up places")
    places: list[Place]
    unknown: Unplaced


class Total(BaseModel):
    what: str
    before: float
    after: float


class ServiceChange(BaseModel):
    service: str
    before: int
    after: int


class DeviceChanges(BaseModel):
    new: list[Device]
    new_count: int
    gone: list[Device]
    gone_count: int
    both: int


class NameCount(BaseModel):
    name: str
    count: int


class NameChanges(BaseModel):
    new: list[NameCount]
    new_count: int
    gone: list[NameCount]
    gone_count: int
    both: int


class HostChanges(BaseModel):
    new: list[RemoteHost]
    new_count: int
    gone: list[RemoteHost]
    gone_count: int
    both: int


class Comparison(BaseModel):
    before: Session
    after: Session
    totals: list[Total]
    services: list[ServiceChange]
    devices: DeviceChanges
    names: NameChanges
    destinations: HostChanges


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
