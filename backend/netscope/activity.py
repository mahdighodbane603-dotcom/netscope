"""When each device was active and what for, in steps of five minutes.

Like the flow tracker, this holds only what is new since the last `drain()`.
The stored history is what NetScope learns a device's normal behaviour from.
"""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

from netscope.models import Packet
from netscope.services import detailed_service, sent_by_client

if TYPE_CHECKING:
    from netscope.devices import DeviceRegistry

STEP = 300
MIN_STEPS = 60  # five hours of activity ...
MIN_DAYS = 3  # ... on three different days before anything counts as normal
_MAX_SERVICES = 64  # per device; a port scan must not fill the database


@dataclass(slots=True)
class Activity:
    mac: str
    start: int
    bytes_sent: int = 0
    bytes_received: int = 0
    packets: int = 0


@dataclass(slots=True)
class ServiceUse:
    mac: str
    service: str
    first_seen: float
    last_seen: float
    bytes: int = 0


class ActivityTracker:
    def __init__(self) -> None:
        self._activity: dict[tuple[str, int], Activity] = {}
        self._services: dict[tuple[str, str], ServiceUse] = {}
        self._known: dict[str, set[str]] = defaultdict(set)

    def add(self, packet: Packet, registry: DeviceRegistry) -> None:
        start = int(packet.ts) // STEP * STEP
        if packet.src_mac in registry.devices:
            entry = self._entry(packet.src_mac, start)
            entry.bytes_sent += packet.length
            entry.packets += 1
            # The router passes on what others do, so it has no services of its own.
            if packet.src_ip and packet.src_mac != registry.gateway_mac and sent_by_client(packet):
                self._add_service(packet)
        if packet.dst_mac in registry.devices:
            entry = self._entry(packet.dst_mac, start)
            entry.bytes_received += packet.length
            entry.packets += 1

    def _entry(self, mac: str, start: int) -> Activity:
        entry = self._activity.get((mac, start))
        if entry is None:
            entry = self._activity[mac, start] = Activity(mac, start)
        return entry

    def _add_service(self, packet: Packet) -> None:
        mac, service = packet.src_mac, detailed_service(packet, packet.dst_port)
        known = self._known[mac]
        if service not in known:
            if len(known) >= _MAX_SERVICES:
                service = "many others"
            known.add(service)
        use = self._services.get((mac, service))
        if use is None:
            use = self._services[mac, service] = ServiceUse(mac, service, packet.ts, packet.ts)
        if packet.ts > use.last_seen:
            use.last_seen = packet.ts
        elif packet.ts < use.first_seen:
            use.first_seen = packet.ts
        use.bytes += packet.length

    def drain(self) -> tuple[list[Activity], list[ServiceUse]]:
        result = list(self._activity.values()), list(self._services.values())
        self._activity, self._services = {}, {}
        return result


@dataclass
class Baseline:
    """What is normal for one device, learned from earlier sessions."""

    mac: str
    steps: int = 0  # five-minute steps with activity
    days: int = 0
    typical: float = 0  # bytes in a step: the middle value
    busy: float = 0  # exceeded in only one of twenty steps
    active_days: dict[int, int] = field(default_factory=dict)  # by hour of the day
    watched_days: dict[int, int] = field(default_factory=dict)  # days NetScope was watching then
    services: frozenset[str] = frozenset()

    @property
    def ready(self) -> bool:
        return self.steps >= MIN_STEPS and self.days >= MIN_DAYS


def learn(rows: Iterable[dict], services: Iterable[dict]) -> dict[str, Baseline]:
    """Builds baselines from stored activity: rows of mac, start and bytes."""
    amounts: dict[str, dict[int, int]] = defaultdict(dict)
    watched: dict[int, set] = defaultdict(set)
    for row in rows:
        steps = amounts[row["mac"]]
        steps[row["start"]] = steps.get(row["start"], 0) + row["bytes"]
        moment = datetime.fromtimestamp(row["start"])
        watched[moment.hour].add(moment.date())
    used: dict[str, set[str]] = defaultdict(set)
    for row in services:
        used[row["mac"]].add(row["service"])

    watched_days = {hour: len(days) for hour, days in watched.items()}
    baselines = {}
    for mac, steps in amounts.items():
        active: dict[int, set] = defaultdict(set)
        for start in steps:
            moment = datetime.fromtimestamp(start)
            active[moment.hour].add(moment.date())
        ordered = sorted(steps.values())
        baselines[mac] = Baseline(
            mac,
            steps=len(ordered),
            days=len(set().union(*active.values())),
            typical=statistics.median(ordered),
            busy=ordered[int(len(ordered) * 0.95)],
            active_days=dict(Counter({hour: len(days) for hour, days in active.items()})),
            watched_days=watched_days,
            services=frozenset(used[mac]),
        )
    return baselines
