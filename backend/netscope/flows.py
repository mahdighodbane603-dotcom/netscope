"""Sums up connections and DNS lookups between two writes to the database.

Both trackers hold only what happened since the last `drain()`. The database
adds these amounts to its totals, so memory stays small however long a capture
runs.
"""

from __future__ import annotations

from dataclasses import dataclass

from netscope.models import Packet
from netscope.stats import service_of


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


class FlowTracker:
    def __init__(self, limit: int = 20_000) -> None:
        self._limit = limit
        self._connections: dict[tuple, Connection] = {}
        self._dns: dict[tuple, DnsRecord] = {}

    @property
    def is_full(self) -> bool:
        """Time to drain early, e.g. while reading a large file at full speed."""
        return len(self._connections) >= self._limit or len(self._dns) >= self._limit

    def add(self, packet: Packet) -> None:
        if packet.src_ip and packet.dst_ip:
            self._add_connection(packet)
        if packet.dns and 5353 not in (packet.src_port, packet.dst_port):
            self._add_dns(packet)

    def drain(self) -> tuple[list[Connection], list[DnsRecord]]:
        result = list(self._connections.values()), list(self._dns.values())
        self._connections, self._dns = {}, {}
        return result

    def _add_connection(self, packet: Packet) -> None:
        sent = _sent_by_client(packet)
        if sent:
            client, server, port = packet.src_ip, packet.dst_ip, packet.dst_port
        else:
            client, server, port = packet.dst_ip, packet.src_ip, packet.src_port
        key = (client, server, port, packet.transport)
        flow = self._connections.get(key)
        if flow is None:
            flow = self._connections[key] = Connection(
                client, server, port, packet.transport, service_of(packet), packet.ts, packet.ts
            )
        flow.packets += 1
        flow.first_seen = min(flow.first_seen, packet.ts)
        flow.last_seen = max(flow.last_seen, packet.ts)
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


def _sent_by_client(packet: Packet) -> bool:
    """Whoever opened the connection is the client. Without having seen the
    start, assume the side with the lower port number is the server."""
    if packet.syn:
        return not packet.ack
    if packet.src_port != packet.dst_port:
        return packet.src_port > packet.dst_port
    return packet.src_ip <= packet.dst_ip  # no ports (ping): any fixed order will do
