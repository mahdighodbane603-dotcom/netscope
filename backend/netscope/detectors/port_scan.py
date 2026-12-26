"""Finds hosts that open connections to unusually many ports or machines."""

from __future__ import annotations

from collections.abc import Iterable

from netscope.config import Thresholds
from netscope.detectors.window import SlidingSet, WindowedGroups
from netscope.models import Alert, Evidence, Packet, Severity
from netscope.netutil import is_group_address, is_local

_WHY = (
    "Scanning is how someone maps which services are reachable before choosing "
    "what to attack. Malware also does it to spread to other machines."
)
_BENIGN = [
    "You or an administrator ran a scanner such as Nmap",
    "A router, antivirus or inventory tool checking the network",
]
_SLOW_BENIGN = [
    "A program that keeps looking for a device that is switched off or was replaced",
    "A monitoring or inventory tool that checks the network in small steps",
    "A capture that only contains one direction, so answers are missing",
]
_SLOW_GROUPS = 2000  # fewer than for fast scans, because these are kept for hours


class PortScanDetector:
    def __init__(self, thresholds: Thresholds) -> None:
        self._t = thresholds
        self._ports = WindowedGroups(thresholds.scan_window)  # (src, dst) -> ports
        self._hosts = WindowedGroups(thresholds.scan_window)  # (src, port) -> hosts
        # The same over hours, but only for attempts without an answer.
        self._slow_ports = WindowedGroups(thresholds.slow_scan_window, _SLOW_GROUPS)
        self._slow_hosts = WindowedGroups(thresholds.slow_scan_window, _SLOW_GROUPS)

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        if packet.transport != "tcp" or not packet.syn:
            return
        if packet.ack:  # somebody answered, so this attempt was an ordinary connection
            client, server, port = packet.dst_ip, packet.src_ip, packet.src_port
            self._slow_ports.discard((client, server), port)
            self._slow_hosts.discard((client, port), server)
            return
        # SYN without ACK is a connection *attempt*.
        src, dst, port = packet.src_ip, packet.dst_ip, packet.dst_port

        ports = self._ports.add((src, dst), port, packet.ts)
        if len(ports) >= self._t.scan_ports:
            self._slow_ports.drop((src, dst))  # one alert for one scan
            yield self._vertical(packet, ports.items())
        else:
            tried = self._slow_ports.add((src, dst), port, packet.ts)
            if len(tried) >= self._t.slow_scan_ports:
                yield self._slow_vertical(packet, tried)
                self._slow_ports.drop((src, dst))  # start over, so it is not reported per packet

        # Browsing touches many internet hosts on port 443, so sweeps only count
        # machines on the local network.
        if is_local(dst) and not is_group_address(dst):
            hosts = self._hosts.add((src, port), dst, packet.ts)
            if len(hosts) >= self._t.scan_hosts:
                self._slow_hosts.drop((src, port))
                yield self._horizontal(packet, hosts.items())
            else:
                tried = self._slow_hosts.add((src, port), dst, packet.ts)
                if len(tried) >= self._t.slow_scan_hosts:
                    yield self._slow_horizontal(packet, tried)
                    self._slow_hosts.drop((src, port))

    def _vertical(self, packet: Packet, ports: list[int]) -> Alert:
        src, dst = packet.src_ip, packet.dst_ip
        return Alert(
            kind="port_scan",
            key=f"port_scan:{src}:{dst}",
            severity=Severity.HIGH,
            title=f"Port scan against {dst}",
            summary=f"{src} tried {len(ports)} different ports on {dst} "
            f"within {self._t.scan_window:.0f} seconds.",
            ts=packet.ts,
            evidence=[
                Evidence(
                    "Distinct ports tried",
                    str(len(ports)),
                    f"{self._t.scan_ports} in {self._t.scan_window:.0f} s",
                ),
                Evidence("Sample of ports", _sample(ports)),
                Evidence("Source is on your network", "yes" if is_local(src) else "no"),
            ],
            why=_WHY,
            benign=_BENIGN,
            next_steps=[
                f"Find out what {src} is and whether someone is testing on purpose.",
                f"Check which services on {dst} are really needed and turn off the rest.",
                "If the source is your own device and nobody ran a scan, check it for malware.",
            ],
        )

    def _horizontal(self, packet: Packet, hosts: list[str]) -> Alert:
        src, port = packet.src_ip, packet.dst_port
        return Alert(
            kind="port_scan",
            key=f"port_scan:{src}:*:{port}",
            severity=Severity.HIGH,
            title=f"Network sweep on port {port}",
            summary=f"{src} tried port {port} on {len(hosts)} local addresses "
            f"within {self._t.scan_window:.0f} seconds.",
            ts=packet.ts,
            evidence=[
                Evidence(
                    "Distinct local addresses tried",
                    str(len(hosts)),
                    f"{self._t.scan_hosts} in {self._t.scan_window:.0f} s",
                ),
                Evidence("Port", str(port)),
            ],
            why=_WHY,
            benign=_BENIGN,
            next_steps=[
                f"Find out what {src} is and what is running on it.",
                "If nobody started a scan, disconnect it and check it for malware.",
            ],
        )

    def _slow_vertical(self, packet: Packet, ports: SlidingSet) -> Alert:
        src, dst, span = packet.src_ip, packet.dst_ip, format_span(ports.span)
        return Alert(
            kind="port_scan",
            key=f"port_scan:{src}:{dst}:slow",
            severity=Severity.MEDIUM,
            title=f"Slow port scan against {dst}",
            summary=f"{src} tried {len(ports)} different ports on {dst} within {span}, "
            "and none of them answered.",
            ts=packet.ts,
            evidence=[
                Evidence(
                    "Distinct ports without an answer",
                    str(len(ports)),
                    f"{self._t.slow_scan_ports} in {format_span(self._t.slow_scan_window)}",
                ),
                Evidence("Time between the first and the last", span),
                Evidence("Sample of ports", _sample(ports.items())),
                Evidence("Source is on your network", "yes" if is_local(src) else "no"),
            ],
            why=f"{_WHY} Going slowly is a way to stay unnoticed.",
            benign=_SLOW_BENIGN,
            next_steps=[
                f"Find out what {src} is and which program on it does this.",
                f"Check that {dst} is on and that its firewall is not blocking a service you use.",
                "If nothing explains it, check the source for malware.",
            ],
        )

    def _slow_horizontal(self, packet: Packet, hosts: SlidingSet) -> Alert:
        src, port, span = packet.src_ip, packet.dst_port, format_span(hosts.span)
        return Alert(
            kind="port_scan",
            key=f"port_scan:{src}:*:{port}:slow",
            severity=Severity.MEDIUM,
            title=f"Slow network sweep on port {port}",
            summary=f"{src} tried port {port} on {len(hosts)} local addresses within {span}, "
            "and none of them answered.",
            ts=packet.ts,
            evidence=[
                Evidence(
                    "Distinct local addresses without an answer",
                    str(len(hosts)),
                    f"{self._t.slow_scan_hosts} in {format_span(self._t.slow_scan_window)}",
                ),
                Evidence("Time between the first and the last", span),
                Evidence("Port", str(port)),
            ],
            why=f"{_WHY} Going slowly is a way to stay unnoticed.",
            benign=_SLOW_BENIGN,
            next_steps=[
                f"Find out what {src} is and what is running on it.",
                "If nothing explains it, disconnect it and check it for malware.",
            ],
        )


def format_span(seconds: float) -> str:
    minutes = round(seconds / 60)
    if minutes < 1:
        return f"{seconds:.0f} seconds"
    if minutes < 120:
        return "1 minute" if minutes == 1 else f"{minutes} minutes"
    return f"{seconds / 3600:.1f} hours".replace(".0 ", " ")


def _sample(ports: list[int]) -> str:
    shown = ", ".join(str(p) for p in sorted(ports)[:12])
    return f"{shown}, …" if len(ports) > 12 else shown
