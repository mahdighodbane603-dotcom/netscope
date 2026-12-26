"""The heart of NetScope: packets go in, statistics and alerts come out.

The analyzer knows nothing about where packets come from or how results are
shown, so live capture, PCAP files and demo mode all share exactly this path.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable

from netscope.config import Thresholds
from netscope.decoder import decode
from netscope.detectors import (
    ArpSpoofDetector,
    Detector,
    NewDeviceDetector,
    PortScanDetector,
    SuspiciousDnsDetector,
    TrafficSpikeDetector,
)
from netscope.devices import DeviceRegistry
from netscope.flows import FlowTracker
from netscope.models import Alert, Packet, RawFrame
from netscope.stats import TrafficStats


class AlertBook:
    """Keeps alerts, merging repeats of the same ongoing activity."""

    def __init__(self, merge_seconds: float, limit: int = 500) -> None:
        self._merge = merge_seconds
        self.alerts: deque[Alert] = deque(maxlen=limit)
        self._latest: dict[str, Alert] = {}
        self._next_id = 1

    def add(self, alert: Alert) -> None:
        current = self._latest.get(alert.key)
        if current and alert.ts - current.last_seen <= self._merge:
            # Same activity still going on: refresh the facts, keep id and start.
            current.last_seen = max(current.last_seen, alert.ts)
            current.severity, current.title = alert.severity, alert.title
            current.summary, current.evidence = alert.summary, alert.evidence
            return
        alert.id, alert.last_seen = self._next_id, alert.ts
        self._next_id += 1
        self.alerts.append(alert)
        self._latest[alert.key] = alert
        if len(self._latest) > 2 * (self.alerts.maxlen or 500):
            self._latest = {a.key: a for a in self.alerts}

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
    ) -> None:
        thresholds = thresholds or Thresholds()
        self.stats = TrafficStats(keep_all=keep_all)
        self.devices = DeviceRegistry(gateway_ip, own_macs)
        self.alerts = AlertBook(thresholds.merge_seconds)
        self.flows = FlowTracker()
        self.undecodable = 0
        self._new_device = NewDeviceDetector(thresholds, known_macs)
        self._detectors: list[Detector] = [
            self._new_device,
            PortScanDetector(thresholds),
            TrafficSpikeDetector(thresholds),
            ArpSpoofDetector(thresholds, self.devices.is_gateway),
            SuspiciousDnsDetector(thresholds),
        ]

    def feed(self, frame: RawFrame) -> None:
        packet = decode(frame)
        if packet is None:
            self.undecodable += 1
        else:
            self.process(packet)

    def process(self, packet: Packet) -> None:
        self.devices.observe(packet)
        self.stats.add(packet, self.devices.gateway_mac)
        self.flows.add(packet)
        for detector in self._detectors:
            for alert in detector.inspect(packet):
                self.alerts.add(alert)

    def add_neighbour(self, ip: str, mac: str, ts: float) -> None:
        """Registers a device found by a scan rather than by its traffic."""
        self.devices.observe_neighbour(mac, ip, ts)
        for alert in self._new_device.observe(mac, ip, ts):
            self.alerts.add(alert)
