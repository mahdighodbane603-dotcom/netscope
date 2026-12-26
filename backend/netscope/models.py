"""Plain data types shared by every layer. No behaviour, no dependencies."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

ETHERNET = 1


@dataclass(slots=True, frozen=True)
class RawFrame:
    """Bytes as they came from a capture source, before decoding."""

    ts: float
    data: bytes
    wire_len: int  # size on the wire; may exceed len(data) in truncated captures
    linktype: int = ETHERNET


@dataclass(slots=True, frozen=True)
class ArpInfo:
    is_reply: bool
    sender_mac: str
    sender_ip: str
    target_ip: str


@dataclass(slots=True, frozen=True)
class DnsInfo:
    is_response: bool
    name: str
    qtype: str
    rcode: int
    addresses: tuple[str, ...] = ()  # answers of a response

    @property
    def is_nxdomain(self) -> bool:
        return self.is_response and self.rcode == 3


@dataclass(slots=True, frozen=True)
class TlsHello:
    """The unencrypted greeting of a TLS connection."""

    is_server: bool
    name: str  # server name the client asks for
    version: int  # chosen by the server, 0 in the client's greeting


@dataclass(slots=True)
class Packet:
    """Header metadata only. NetScope never keeps payload bytes: `payload` is a
    view that the analyzer drops before anything else sees the packet."""

    ts: float
    length: int
    src_mac: str = ""
    dst_mac: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    transport: str = "other"  # tcp | udp | icmp | arp | igmp | other
    src_port: int = 0
    dst_port: int = 0
    syn: bool = False
    ack: bool = False
    arp: ArpInfo | None = None
    dns: DnsInfo | None = None
    tls: TlsHello | None = None
    device_name: str = ""  # announced by the sender through DHCP or mDNS
    service: str = ""  # its name, filled in by the analyzer
    has_content: bool = False  # more than an empty handshake packet
    payload: memoryview | None = None


class Severity(StrEnum):
    INFO = "info"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(slots=True, frozen=True)
class Evidence:
    """One measured fact behind an alert, next to the limit it was compared with."""

    label: str
    observed: str
    threshold: str = ""


@dataclass(slots=True)
class Alert:
    kind: str
    key: str  # alerts with the same key are merged while the activity continues
    severity: Severity
    title: str
    summary: str
    ts: float
    evidence: list[Evidence]
    why: str
    benign: list[str]
    next_steps: list[str]
    last_seen: float = 0.0
    id: int = 0
    reviewed: bool = False
    muted: bool = False
    verdict: str = ""  # "false_alarm" if the user said so


@dataclass(slots=True)
class Device:
    mac: str
    first_seen: float
    last_seen: float
    ips: list[str] = field(default_factory=list)
    vendor: str = ""
    hostname: str = ""
    label: str = ""
    role: str = ""  # "gateway", "this device" or empty
    bytes_sent: int = 0
    bytes_received: int = 0
    trusted: bool = False  # by the user
