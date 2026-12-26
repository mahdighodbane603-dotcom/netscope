"""Running traffic statistics with bounded memory."""

from __future__ import annotations

from collections import Counter, deque
from typing import Literal

from netscope.models import Packet
from netscope.netutil import is_group_address, is_local

Direction = Literal["download", "upload", "local"]
DIRECTIONS: tuple[Direction, ...] = ("download", "upload", "local")

_TCP_SERVICES = {
    22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB",
    587: "SMTP", 993: "IMAPS", 3389: "RDP", 8080: "HTTP", 8443: "HTTPS",
}  # fmt: skip
_UDP_SERVICES = {
    53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP", 443: "QUIC", 1900: "SSDP",
    3478: "STUN/TURN", 5353: "mDNS",
}  # fmt: skip


def service_of(packet: Packet) -> str:
    """Names the protocol from its port. A guess: ports are only a convention."""
    if packet.transport in ("tcp", "udp"):
        table = _TCP_SERVICES if packet.transport == "tcp" else _UDP_SERVICES
        name = table.get(packet.dst_port) or table.get(packet.src_port)
        return name or f"Other {packet.transport.upper()}"
    return {"icmp": "ICMP", "arp": "ARP", "igmp": "IGMP"}.get(packet.transport, "Other")


class TimeSeries:
    """Bytes per second, split by direction.

    Live sessions run indefinitely, so old seconds are dropped. A PCAP must stay
    visible from start to end, so buckets are merged into wider ones instead.
    """

    def __init__(self, max_buckets: int = 3600, keep_all: bool = False) -> None:
        self.width = 1
        self._max = max_buckets
        self._keep_all = keep_all
        self._buckets: dict[int, dict[str, int]] = {}

    def add(self, ts: float, direction: Direction, size: int) -> None:
        index = int(ts) // self.width
        bucket = self._buckets.get(index)
        if bucket is None:
            bucket = self._buckets[index] = dict.fromkeys(DIRECTIONS, 0)
            if len(self._buckets) > self._max:
                self._shrink()
                self.add(ts, direction, size)
                return
        bucket[direction] += size

    def _shrink(self) -> None:
        if not self._keep_all:
            newest = max(self._buckets)
            self._buckets = {i: b for i, b in self._buckets.items() if i > newest - self._max * 0.9}
            # Buckets far in the "future" (clock jump) could leave nothing to trim.
            while len(self._buckets) >= self._max:
                del self._buckets[min(self._buckets)]
            return
        while len(self._buckets) > self._max // 2:
            self.width *= 2
            merged: dict[int, dict[str, int]] = {}
            for index, bucket in self._buckets.items():
                target = merged.setdefault(index // 2, dict.fromkeys(DIRECTIONS, 0))
                for name, size in bucket.items():
                    target[name] += size
            self._buckets = merged

    def series(
        self, start: float, end: float, max_points: int = 150, growing: bool = False
    ) -> dict:
        """Average rates for [start, end], on a regular grid including idle gaps.

        While traffic is still arriving (`growing`), the last grid step is left
        out until it is complete. Otherwise the line would always end in a dip.
        """
        span = max(end - start, 1)
        step = self.width
        while span / step > max_points:
            step *= 2
        first, last = int(start) // step, int(end) // step
        if growing and last > first and (int(end) + 1) % step:
            last -= 1
        totals = {i: dict.fromkeys(DIRECTIONS, 0) for i in range(first, last + 1)}
        for index, bucket in self._buckets.items():
            target = totals.get(index * self.width // step)
            if target is not None:
                for name, size in bucket.items():
                    target[name] += size
        return {
            "step": step,
            "times": [i * step for i in totals],
            **{name: [t[name] / step for t in totals.values()] for name in DIRECTIONS},
        }


class BoundedCounter:
    """Counts by key, forgetting the smallest entries when it grows too large."""

    def __init__(self, limit: int = 5000) -> None:
        self._limit = limit
        self.counts: Counter[str] = Counter()

    def add(self, key: str, amount: int = 1) -> None:
        self.counts[key] += amount
        if len(self.counts) > self._limit:
            self.counts = Counter(dict(self.counts.most_common(self._limit // 2)))
            self.counts[key] = max(self.counts[key], amount)

    def top(self, n: int) -> list[tuple[str, int]]:
        return self.counts.most_common(n)


class TrafficStats:
    def __init__(self, keep_all: bool = False) -> None:
        self.series = TimeSeries(keep_all=keep_all)
        self.packets = 0
        self.bytes = 0
        self.first_ts = 0.0
        self.last_ts = 0.0
        self.protocols: Counter[str] = Counter()
        self.sent = BoundedCounter()
        self.received = BoundedCounter()
        self.hosts = BoundedCounter()
        self.dns_queries = 0
        self.dns_responses = 0
        self.dns_failures = 0
        self.domains = BoundedCounter()
        self.dns_clients = BoundedCounter()
        self.recent_dns: deque[dict] = deque(maxlen=100)

    def add(self, packet: Packet, gateway_mac: str = "") -> None:
        if not self.packets:
            self.first_ts = packet.ts
        self.packets += 1
        self.bytes += packet.length
        self.first_ts = min(self.first_ts, packet.ts)
        self.last_ts = max(self.last_ts, packet.ts)
        self.series.add(packet.ts, direction_of(packet, gateway_mac), packet.length)
        self.protocols[service_of(packet)] += packet.length
        if packet.src_ip and not is_group_address(packet.src_ip):
            self.sent.add(packet.src_ip, packet.length)
            self.hosts.add(packet.src_ip, packet.length)
        if packet.dst_ip and not is_group_address(packet.dst_ip):
            self.received.add(packet.dst_ip, packet.length)
            self.hosts.add(packet.dst_ip, packet.length)
        if packet.dns and 5353 not in (packet.src_port, packet.dst_port):
            self._add_dns(packet)

    def _add_dns(self, packet: Packet) -> None:
        dns = packet.dns
        if dns.is_response:
            self.dns_responses += 1
            self.dns_failures += dns.is_nxdomain
            # Fill in the outcome of the matching query, newest first.
            for entry in self.recent_dns:
                if (entry["client"], entry["name"], entry["type"], entry["status"]) == (
                    packet.dst_ip, dns.name, dns.qtype, "pending",
                ):  # fmt: skip
                    entry["status"] = {0: "ok", 2: "server failure", 3: "not found"}.get(
                        dns.rcode, f"error {dns.rcode}"
                    )
                    break
            return
        self.dns_queries += 1
        self.domains.add(dns.name)
        self.dns_clients.add(packet.src_ip)
        self.recent_dns.appendleft(
            {
                "ts": packet.ts,
                "client": packet.src_ip,
                "name": dns.name,
                "type": dns.qtype,
                "status": "pending",
            }
        )


def direction_of(packet: Packet, gateway_mac: str = "") -> Direction:
    if not packet.src_ip:
        return "local"
    src_local = is_local(packet.src_ip)
    dst_local = is_local(packet.dst_ip) or is_group_address(packet.dst_ip)
    if src_local and dst_local:
        return "local"
    if src_local:
        return "upload"
    if dst_local:
        return "download"
    # Home IPv6 devices have public addresses, so ask who handed us the frame.
    if gateway_mac:
        return "download" if packet.src_mac == gateway_mac else "upload"
    return "local"
