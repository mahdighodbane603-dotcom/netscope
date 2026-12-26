"""Compares each device with its own past instead of with a fixed limit.

Three questions, each easy to check by hand:

* Does it move far more data than in its busiest times?
* Does a device with few, fixed tasks use a service it never used before?
* Is it active at an hour at which it was never active?

Nothing is reported before a device has been watched long enough (see
`activity.MIN_STEPS`), and never for the router, which only passes traffic on.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime

from netscope.activity import STEP, Baseline
from netscope.config import Thresholds
from netscope.models import Alert, Evidence, Packet, Severity
from netscope.netutil import is_local
from netscope.services import detailed_service, sent_by_client

_IGNORED = {"DNS", "mDNS", "DHCP", "NTP", "ICMP", "IGMP", "SSDP", "LLMNR", "NetBIOS", "ARP"}


class BehaviourDetector:
    def __init__(
        self,
        thresholds: Thresholds,
        baselines: dict[str, Baseline],
        name_of: Callable[[str], str],
        is_gateway: Callable[[str], bool],
    ) -> None:
        self._t = thresholds
        self.load(baselines)
        self._name_of, self._is_gateway = name_of, is_gateway
        self._amounts: dict[str, list[int]] = {}  # mac -> [step, bytes]
        self._reported: set[tuple] = set()

    def load(self, baselines: dict[str, Baseline]) -> None:
        """Also called during long captures, so they keep learning."""
        self._baselines = {mac: b for mac, b in baselines.items() if b.ready}

    @property
    def active(self) -> bool:
        return bool(self._baselines)

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        if not self._baselines:
            return
        for mac in (packet.src_mac, packet.dst_mac):
            baseline = self._baselines.get(mac)
            if baseline is None or self._is_gateway(mac):
                continue
            step = int(packet.ts) // STEP
            amount = self._amounts.get(mac)
            if amount is None or amount[0] != step:
                amount = self._amounts[mac] = [step, 0]
            amount[1] += packet.length
            yield from self._volume(packet, baseline, amount)
            yield from self._hour(packet, baseline, amount)
        baseline = self._baselines.get(packet.src_mac)
        if baseline and packet.src_ip and not self._is_gateway(packet.src_mac):
            yield from self._service(packet, baseline)

    def _first(self, *what) -> bool:
        if what in self._reported or len(self._reported) > 10_000:
            return False
        self._reported.add(what)
        return True

    def _volume(self, packet: Packet, baseline: Baseline, amount: list[int]) -> Iterable[Alert]:
        limit = max(self._t.behaviour_floor, baseline.busy * self._t.behaviour_factor)
        if amount[1] <= limit or not self._first(baseline.mac, "volume", amount[0]):
            return
        name = self._name_of(baseline.mac)
        yield Alert(
            kind="behaviour",
            key=f"behaviour:{baseline.mac}:volume",
            severity=Severity.MEDIUM,
            title=f"{name} moves far more data than usual",
            summary=f"{name} passed {_mb(amount[1])} within five minutes. "
            f"In its busiest times it moved {_mb(baseline.busy)}.",
            ts=packet.ts,
            evidence=[
                Evidence("Data in five minutes", _mb(amount[1]), f"above {_mb(limit)}"),
                Evidence("Typical for this device", _mb(baseline.typical)),
                _learned(baseline),
            ],
            why="A device that suddenly sends or receives much more than ever may be copying "
            "data out, or may be taking part in an attack on others.",
            benign=["A large update, backup or download", "A new way of using the device"],
            next_steps=[
                "Open the device's page and see which connections are new.",
                "If you know the reason, mark the alert as a false alarm.",
            ],
        )

    def _service(self, packet: Packet, baseline: Baseline) -> Iterable[Alert]:
        # Only for devices with few tasks. Laptops and phones try new things daily.
        if len(baseline.services) > self._t.behaviour_simple or not sent_by_client(packet):
            return
        service = detailed_service(packet, packet.dst_port)
        if service in baseline.services or service in _IGNORED or service.startswith("Other "):
            return
        if not self._first(baseline.mac, "service", service):
            return
        name = self._name_of(baseline.mac)
        where = "on your network" if is_local(packet.dst_ip) else "on the internet"
        yield Alert(
            kind="behaviour",
            key=f"behaviour:{baseline.mac}:service:{service}",
            severity=Severity.MEDIUM,
            title=f"{name} does something new: {service}",
            summary=f"{name} contacted {packet.dst_ip} {where} using {service}, which it never "
            "did before.",
            ts=packet.ts,
            evidence=[
                Evidence("New service", service, "not used before"),
                Evidence("Contacted", packet.dst_ip),
                Evidence("Usual services", ", ".join(sorted(baseline.services)[:8])),
                _learned(baseline),
            ],
            why="Devices such as speakers and thermostats do the same few things for years. "
            "Something new can mean that someone else controls the device.",
            benign=["A new function after an update", "Something you set up yourself"],
            next_steps=[
                "Check whether the device was updated or changed recently.",
                "Look up the contacted address on the Connections page.",
                "If you cannot explain it, disconnect the device and reset it.",
            ],
        )

    def _hour(self, packet: Packet, baseline: Baseline, amount: list[int]) -> Iterable[Alert]:
        if amount[1] < self._t.behaviour_hour_floor:
            return
        hour = datetime.fromtimestamp(packet.ts).hour
        watched = baseline.watched_days.get(hour, 0)
        if watched < self._t.behaviour_hour_days or baseline.active_days.get(hour):
            return
        if not self._first(baseline.mac, "hour", hour, int(packet.ts) // 86_400):
            return
        name = self._name_of(baseline.mac)
        yield Alert(
            kind="behaviour",
            key=f"behaviour:{baseline.mac}:hour:{hour}",
            severity=Severity.INFO,
            title=f"{name} is active at an unusual hour",
            summary=f"{name} moved {_mb(amount[1])} around {hour}:00. NetScope was watching at "
            f"that time on {watched} days and never saw it active.",
            ts=packet.ts,
            evidence=[
                Evidence("Time", f"{hour}:00 to {hour}:59", "never active before"),
                Evidence("Days watched at that time", str(watched)),
                _learned(baseline),
            ],
            why="Unexpected activity at night can be an update, or something running "
            "without your knowledge.",
            benign=["An automatic update or backup", "A change in your own habits"],
            next_steps=["Look at what the device contacted at that time."],
        )


def _learned(baseline: Baseline) -> Evidence:
    hours = round(baseline.steps * STEP / 3600)
    return Evidence("Learned from", f"{hours} hours of activity on {baseline.days} days")


def _mb(size: float) -> str:
    return f"{size / 1e6:,.0f} MB" if size >= 1e7 else f"{size / 1e6:.1f} MB"
