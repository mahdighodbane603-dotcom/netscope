"""Compares current traffic with a robust baseline of the last few minutes."""

from __future__ import annotations

from collections import Counter, deque
from collections.abc import Iterable
from statistics import median

from netscope.config import Thresholds
from netscope.models import Alert, Evidence, Packet, Severity
from netscope.netutil import format_rate


class TrafficSpikeDetector:
    def __init__(self, thresholds: Thresholds) -> None:
        self._t = thresholds
        self._history: deque[float] = deque(maxlen=thresholds.spike_history_bins)
        self._held: list[float] = []  # high bins, kept out of the baseline for now
        self._bin: int | None = None
        self._bytes = 0
        self._pairs: Counter[tuple[str, str]] = Counter()

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        index = int(packet.ts // self._t.spike_bin_seconds)
        if self._bin is None:
            self._bin = index
        if index > self._bin:
            alert = self._close_bin()
            # Quiet bins count too, but a long gap only needs to fill the history.
            for _ in range(min(index - self._bin - 1, self._t.spike_history_bins)):
                self._learn(0.0)
            self._bin = index
            if alert:
                yield alert
        self._bytes += packet.length
        if packet.src_ip:
            self._pairs[(packet.src_ip, packet.dst_ip)] += packet.length

    def _learn(self, rate: float) -> None:
        self._held.clear()
        self._history.append(rate)

    def _close_bin(self) -> Alert | None:
        rate = self._bytes / self._t.spike_bin_seconds
        pairs, self._pairs, self._bytes = self._pairs, Counter(), 0
        end = (self._bin + 1) * self._t.spike_bin_seconds

        if len(self._history) < self._t.spike_min_history:
            self._learn(rate)
            return None
        typical = median(self._history)
        # Median absolute deviation: how much this network normally varies.
        spread = median(abs(value - typical) for value in self._history)
        limit = max(
            typical * self._t.spike_factor,
            typical + spread * self._t.spike_deviations,
            self._t.spike_floor,
        )
        if rate <= limit:
            self._learn(rate)
            return None

        self._held.append(rate)
        if len(self._held) >= self._t.spike_accept_bins:
            self._history.clear()
            self._history.extend(self._held)
            self._held.clear()
            return None
        if len(self._held) < self._t.spike_sustained_bins:
            return None
        return self._alert(rate, typical, limit, pairs, end)

    def _alert(
        self, rate: float, typical: float, limit: float, pairs: Counter, end: float
    ) -> Alert:
        evidence = [
            Evidence("Current rate", format_rate(rate), format_rate(limit)),
            Evidence("Typical rate (median)", format_rate(typical)),
            Evidence("Lasted at least", f"{len(self._held) * self._t.spike_bin_seconds} s"),
        ]
        summary = f"Traffic reached {format_rate(rate)}"
        if typical > 0:
            summary += f", about {rate / typical:.0f} times the recent typical rate"
        if pairs:
            (src, dst), size = pairs.most_common(1)[0]
            share = size / max(sum(pairs.values()), 1)
            evidence.append(Evidence("Largest flow", f"{src} → {dst} ({share:.0%})"))
            summary += f". Most of it is {src} → {dst}" if share > 0.5 else ""
        return Alert(
            kind="traffic_spike",
            key="traffic_spike",
            severity=Severity.MEDIUM,
            title="Unusual traffic spike",
            summary=summary + ".",
            ts=end,
            evidence=evidence,
            why="A sudden jump can mean data being copied out, a device taking part in an "
            "attack, or simply something using all your bandwidth.",
            benign=[
                "A large download, game update or cloud backup",
                "A video call or 4K stream starting on a quiet network",
            ],
            next_steps=[
                "Look at the largest flow: do you know the device and what it is doing?",
                "Be more careful if the traffic is an upload to an address you do not know.",
            ],
        )
