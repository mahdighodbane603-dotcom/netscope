"""Finds hosts that open connections to unusually many ports or machines."""

from __future__ import annotations

from collections.abc import Iterable

from netscope.config import Thresholds
from netscope.detectors.window import WindowedGroups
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


class PortScanDetector:
    def __init__(self, thresholds: Thresholds) -> None:
        self._t = thresholds
        self._ports = WindowedGroups(thresholds.scan_window)  # (src, dst) -> ports
        self._hosts = WindowedGroups(thresholds.scan_window)  # (src, port) -> hosts

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        # SYN without ACK is a connection *attempt*; replies are not counted.
        if packet.transport != "tcp" or not packet.syn or packet.ack:
            return
        src, dst, port = packet.src_ip, packet.dst_ip, packet.dst_port

        ports = self._ports.add((src, dst), port, packet.ts)
        if len(ports) >= self._t.scan_ports:
            yield self._vertical(packet, ports.items())

        # Browsing touches many internet hosts on port 443, so sweeps only count
        # machines on the local network.
        if is_local(dst) and not is_group_address(dst):
            hosts = self._hosts.add((src, port), dst, packet.ts)
            if len(hosts) >= self._t.scan_hosts:
                yield self._horizontal(packet, hosts.items())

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


def _sample(ports: list[int]) -> str:
    shown = ", ".join(str(p) for p in sorted(ports)[:12])
    return f"{shown}, …" if len(ports) > 12 else shown
