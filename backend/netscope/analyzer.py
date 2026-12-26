"""The heart of NetScope: packets go in, statistics and alerts come out.

The analyzer knows nothing about where packets come from or how results are
shown, so live capture, PCAP files and demo mode all share exactly this path.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Iterator

from netscope.activity import ActivityTracker, Baseline
from netscope.config import Thresholds
from netscope.decoder import decode
from netscope.detectors import (
    ArpSpoofDetector,
    BehaviourDetector,
    Detector,
    NewDeviceDetector,
    PortScanDetector,
    Rule,
    RuleDetector,
    SuspiciousDnsDetector,
    TrafficSpikeDetector,
)
from netscope.devices import DeviceRegistry
from netscope.flows import FlowTracker
from netscope.models import Alert, Packet, RawFrame, Severity
from netscope.services import service_of
from netscope.stats import TrafficStats
from netscope.tls import HelloReader

_RANK = list(Severity)  # from info to critical
_BIGGEST_EMPTY = 134  # Ethernet, IP and TCP headers with every option


class AlertBook:
    """Keeps alerts, merging repeats of the same ongoing activity."""

    def __init__(
        self, merge_seconds: float, limit: int = 500, mutes: dict[str, float | None] | None = None
    ) -> None:
        self.mutes = mutes or {}  # key -> until when, None without an end
        self._merge = merge_seconds
        self.alerts: list[Alert] = []
        self._limit = limit
        self._latest: dict[str, Alert] = {}
        self._next_id = 1

    def add(self, alert: Alert) -> None:
        current = self._latest.get(alert.key)
        if current and alert.ts - current.last_seen <= self._merge:
            # Same activity still going on: refresh the facts, keep id and start.
            current.last_seen = max(current.last_seen, alert.ts)
            current.severity, current.title = alert.severity, alert.title
            current.summary, current.evidence = alert.summary, alert.evidence
            current.muted = self.is_muted(current)  # a mute may have run out
            return
        alert.id, alert.last_seen = self._next_id, alert.ts
        alert.muted = self.is_muted(alert)
        self._next_id += 1
        self.alerts.append(alert)
        if len(self.alerts) > self._limit:
            # The oldest of the least serious ones. Otherwise a flood of invented
            # devices could push a critical alert out of sight.
            self.alerts.remove(min(self.alerts, key=lambda a: _RANK.index(a.severity)))
        self._latest[alert.key] = alert
        if len(self._latest) > 2 * self._limit:
            self._latest = {a.key: a for a in self.alerts}

    def is_muted(self, alert: Alert) -> bool:
        """Muted alerts are still recorded, but nobody is bothered with them."""
        now = time.time()
        return any(
            key in self.mutes and (self.mutes[key] is None or self.mutes[key] > now)
            for key in (alert.key, f"kind:{alert.kind}")
        )

    def change_mutes(self, mutes: dict[str, float | None]) -> None:
        self.mutes = mutes
        for alert in self.alerts:
            alert.muted = self.is_muted(alert)

    def get(self, alert_id: int) -> Alert | None:
        return next((a for a in self.alerts if a.id == alert_id), None)


class Analyzer:
    def __init__(
        self,
        thresholds: Thresholds | None = None,
        *,
        known_macs: Iterable[str] = (),
        gateway_ip: str = "",
        own_macs: frozenset[str] = frozenset(),
        keep_all: bool = False,
        baselines: dict[str, Baseline] | None = None,
        rules: Iterable[Rule] = (),
        mutes: dict[str, float | None] | None = None,
    ) -> None:
        thresholds = thresholds or Thresholds()
        self.stats = TrafficStats(keep_all=keep_all)
        self.devices = DeviceRegistry(gateway_ip, own_macs)
        self.alerts = AlertBook(thresholds.merge_seconds, mutes=mutes)
        self.flows = FlowTracker()
        self.activity = ActivityTracker()
        self.undecodable = 0
        self._hellos = HelloReader()
        self.rules = RuleDetector(rules, self.devices.name_of)
        self.behaviour = BehaviourDetector(
            thresholds, baselines or {}, self.devices.name_of, self.devices.is_gateway_mac
        )
        self._new_device = NewDeviceDetector(thresholds, known_macs)
        self._spike = TrafficSpikeDetector(thresholds)
        self._scan = PortScanDetector(thresholds)
        self._arp = ArpSpoofDetector(thresholds, self.devices.is_gateway)
        self._dns = SuspiciousDnsDetector(thresholds)

    def _detectors(self, packet: Packet) -> Iterator[Detector]:
        """Those that could have something to say. Most packets are of no interest to most."""
        yield self._new_device
        yield self._spike
        if packet.syn:
            yield self._scan
        if packet.dns:
            yield self._dns
        if packet.transport == "arp":
            yield self._arp
        if self.rules.active:
            yield self.rules
        if self.behaviour.active:
            yield self.behaviour

    def feed(self, frame: RawFrame) -> None:
        packet = decode(frame)
        if packet is None:
            self.undecodable += 1
        else:
            self.process(packet)

    def process(self, packet: Packet) -> None:
        packet.has_content = packet.payload is not None or packet.length > _BIGGEST_EMPTY
        if packet.payload is not None:
            packet.tls = self._hellos.read(packet)
            packet.payload = None  # contents end here
        packet.service = service_of(packet)
        self.devices.observe(packet)
        self.stats.add(packet, self.devices.gateway_mac)
        self.flows.add(packet)
        self.activity.add(packet, self.devices)
        for detector in self._detectors(packet):
            for alert in detector.inspect(packet):
                self.alerts.add(alert)

    def add_neighbour(self, ip: str, mac: str, ts: float) -> None:
        """Registers a device found by a scan rather than by its traffic."""
        self.devices.observe_neighbour(mac, ip, ts)
        for alert in self._new_device.observe(mac, ip, ts):
            self.alerts.add(alert)
