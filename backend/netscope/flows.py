"""Sums up connections, DNS lookups and TLS greetings between two writes to the database.

The tracker holds only what happened since the last `drain()`. The database
adds these amounts to its totals, so memory stays small however long a capture
runs.
"""

from __future__ import annotations

from dataclasses import dataclass

from netscope.models import Packet
from netscope.services import dns_provider, sent_by_client, service_of


@dataclass(slots=True)
class Connection:
    client_ip: str
    server_ip: str
    server_port: int
    transport: str
    service: str
    first_seen: float
    last_seen: float
    packets: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    server_name: str = ""
    has_content: bool = False


@dataclass(slots=True)
class DnsRecord:
    client_ip: str
    name: str
    type: str
    first_seen: float
    last_seen: float
    queries: int = 0
    answers: int = 0
    failures: int = 0


@dataclass(slots=True)
class TlsRecord:
    client_ip: str
    server_ip: str
    server_port: int
    name: str
    first_seen: float
    last_seen: float
    version: int = 0
    connections: int = 0


class FlowTracker:
    def __init__(self, limit: int = 20_000) -> None:
        self._limit = limit
        self._connections: dict[tuple, Connection] = {}
        self._dns: dict[tuple, DnsRecord] = {}
        self._tls: dict[tuple, TlsRecord] = {}
        # These two stay across drains, so they have limits of their own.
        self._names: dict[str, str] = {}  # address -> name it was looked up by
        self._greeted: dict[tuple, str] = {}  # connection -> name in the client's greeting

    @property
    def is_full(self) -> bool:
        """Time to drain early, e.g. while reading a large file at full speed."""
        return len(self._connections) >= self._limit or len(self._dns) >= self._limit

    def add(self, packet: Packet) -> None:
        if packet.src_ip and packet.dst_ip:
            self._add_connection(packet)
        if packet.dns and 5353 not in (packet.src_port, packet.dst_port):
            self._add_dns(packet)
        if packet.tls:
            self._add_tls(packet)

    def drain(self) -> tuple[list[Connection], list[DnsRecord], list[TlsRecord]]:
        result = tuple(list(d.values()) for d in (self._connections, self._dns, self._tls))
        self._connections, self._dns, self._tls = {}, {}, {}
        return result

    def _remember(self, book: dict, key, name: str) -> None:
        if len(book) >= self._limit:
            for old in list(book)[: self._limit // 2]:
                del book[old]
        book[key] = name

    def _add_connection(self, packet: Packet) -> None:
        sent = sent_by_client(packet)
        if sent:
            client, server, port = packet.src_ip, packet.dst_ip, packet.dst_port
        else:
            client, server, port = packet.dst_ip, packet.src_ip, packet.src_port
        key = (client, server, port, packet.transport)
        flow = self._connections.get(key)
        if flow is None:
            flow = self._connections[key] = Connection(
                client, server, port, packet.transport, packet.service or service_of(packet),
                packet.ts, packet.ts, server_name=self._names.get(server, ""),
            )  # fmt: skip
        flow.packets += 1
        flow.has_content |= packet.has_content
        if packet.ts > flow.last_seen:
            flow.last_seen = packet.ts
        elif packet.ts < flow.first_seen:
            flow.first_seen = packet.ts
        if sent:
            flow.bytes_sent += packet.length
        else:
            flow.bytes_received += packet.length

    def _add_dns(self, packet: Packet) -> None:
        dns = packet.dns
        client = packet.dst_ip if dns.is_response else packet.src_ip
        key = (client, dns.name, dns.qtype)
        record = self._dns.get(key)
        if record is None:
            record = self._dns[key] = DnsRecord(client, dns.name, dns.qtype, packet.ts, packet.ts)
        record.first_seen = min(record.first_seen, packet.ts)
        record.last_seen = max(record.last_seen, packet.ts)
        record.queries += not dns.is_response
        record.answers += dns.is_response
        record.failures += dns.is_nxdomain
        for address in dns.addresses:
            self._remember(self._names, address, dns.name)

    def _add_tls(self, packet: Packet) -> None:
        hello = packet.tls
        if hello.is_server:
            client, server = (packet.dst_ip, packet.dst_port), (packet.src_ip, packet.src_port)
            name = self._greeted.pop((client, server), "")
        else:
            client, server = (packet.src_ip, packet.src_port), (packet.dst_ip, packet.dst_port)
            name = hello.name
            self._remember(self._greeted, (client, server), name)
        key = (client[0], *server, name)
        record = self._tls.get(key)
        if record is None:
            record = self._tls[key] = TlsRecord(client[0], *server, name, packet.ts, packet.ts)
        record.first_seen = min(record.first_seen, packet.ts)
        record.last_seen = max(record.last_seen, packet.ts)
        record.connections += not hello.is_server
        if hello.is_server:
            record.version = min(record.version or hello.version, hello.version)
        flow = self._connections.get((client[0], *server, "tcp"))
        if name and flow:
            flow.server_name = name
            if flow.service == "HTTPS" and dns_provider("", name):
                flow.service = "DNS over HTTPS"
