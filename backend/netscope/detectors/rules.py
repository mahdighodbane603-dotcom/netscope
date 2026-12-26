"""Alert rules written by the user."""

from __future__ import annotations

import ipaddress
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime

from netscope.detectors.new_device import lan_identity
from netscope.models import Alert, Evidence, Packet, Severity
from netscope.services import sent_by_client

_HOUR = 3600


@dataclass
class Rule:
    """`kind` says what `value` means:

    contact: an address or network, domain: a name including everything below
    it, port: such as "22" or "53/udp", volume: megabytes within an hour.
    """

    id: int
    name: str
    kind: str
    value: str
    device: str = ""  # MAC address, or empty for every device
    from_hour: int | None = None  # local time; both or none
    to_hour: int | None = None
    severity: str = "medium"
    enabled: bool = True

    def active_at(self, ts: float) -> bool:
        if self.from_hour is None or self.to_hour is None:
            return True
        hour = datetime.fromtimestamp(ts).hour
        if self.from_hour < self.to_hour:
            return self.from_hour <= hour < self.to_hour
        return hour >= self.from_hour or hour < self.to_hour  # across midnight


@dataclass
class _Volume:
    minutes: deque = field(default_factory=deque)  # [minute, bytes]
    total: int = 0

    def add(self, ts: float, size: int) -> int:
        minute = int(ts) // 60
        if self.minutes and self.minutes[-1][0] == minute:
            self.minutes[-1][1] += size
        else:
            self.minutes.append([minute, size])
            while self.minutes[0][0] <= minute - 60:
                self.total -= self.minutes.popleft()[1]
        self.total += size
        return self.total


class RuleDetector:
    def __init__(self, rules: Iterable[Rule], name_of: Callable[[str], str]) -> None:
        self._name_of = name_of
        self._told: dict[tuple, float] = {}
        self.load(rules)

    def load(self, rules: Iterable[Rule]) -> None:
        """Also called while a capture runs, when the user changes a rule."""
        self._rules = [(rule, self._matcher(rule)) for rule in rules if rule.enabled]

    @property
    def active(self) -> bool:
        return bool(self._rules)

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        for rule, match in self._rules:
            if rule.device and rule.device not in (packet.src_mac, packet.dst_mac):
                continue
            facts = match(packet)
            if facts and rule.active_at(packet.ts) and self._due(rule, facts[0], packet.ts):
                yield self._alert(rule, packet, *facts)

    def _due(self, rule: Rule, mac: str, ts: float) -> bool:
        """A rule can match every packet; one report a second is plenty."""
        if abs(ts - self._told.get((rule.id, mac), 0)) < 1:
            return False
        if len(self._told) > 10_000:
            self._told.clear()
        self._told[rule.id, mac] = ts
        return True

    # Each matcher returns (device, what it did, evidence) or None.

    def _matcher(self, rule: Rule):
        return {
            "contact": self._contact, "domain": self._domain,
            "port": self._port, "volume": self._volume,
        }[rule.kind](rule)  # fmt: skip

    def _contact(self, rule: Rule):
        network = ipaddress.ip_network(rule.value, strict=False)
        seen: dict[str, bool] = {}

        def inside(ip: str) -> bool:
            if ip not in seen:
                if len(seen) > 20_000:
                    seen.clear()
                seen[ip] = bool(ip) and ipaddress.ip_address(ip) in network
            return seen[ip]

        def match(packet: Packet):
            if inside(packet.dst_ip):
                return packet.src_mac, f"sent data to {packet.dst_ip}", packet.dst_ip
            if inside(packet.src_ip):
                return packet.dst_mac, f"received data from {packet.src_ip}", packet.src_ip
            return None

        return match

    def _domain(self, rule: Rule):
        domain = rule.value.lower().strip(".")

        def match(packet: Packet):
            name = ""
            if packet.dns and not packet.dns.is_response:
                name = packet.dns.name
            elif packet.tls and not packet.tls.is_server:
                name = packet.tls.name
            if name == domain or name.endswith(f".{domain}"):
                verb = "looked up" if packet.dns else "connected to"
                return packet.src_mac, f"{verb} {name}", name
            return None

        return match

    def _port(self, rule: Rule):
        number, _, transport = rule.value.partition("/")
        port = int(number)

        def match(packet: Packet):
            if packet.dst_port != port or (transport and packet.transport != transport):
                return None
            if not sent_by_client(packet):
                return None
            return (
                packet.src_mac,
                f"contacted port {port} of {packet.dst_ip}",
                f"{packet.dst_ip}, port {port}/{packet.transport}",
            )

        return match

    def _volume(self, rule: Rule):
        limit = float(rule.value) * 1e6
        amounts: dict[str, _Volume] = {}

        def match(packet: Packet):
            identity = lan_identity(packet)
            macs = {rule.device} if rule.device else {identity[0]} if identity else set()
            for mac in macs:
                if mac not in amounts and len(amounts) > 2000:
                    continue
                total = amounts.setdefault(mac, _Volume()).add(packet.ts, packet.length)
                if total > limit:
                    amount = f"{total / 1e6:,.0f} MB"
                    return mac, f"moved {amount} within an hour", amount
            return None

        return match

    def _alert(self, rule: Rule, packet: Packet, mac: str, action: str, observed: str) -> Alert:
        name = self._name_of(mac)
        limit = {
            "contact": "rule: {}",
            "domain": "rule: {} and names below it",
            "port": "rule: port {}",
            "volume": "rule: {} MB an hour",
        }[rule.kind].format(rule.value)
        evidence = [Evidence("Device", name), Evidence("Observed", observed, limit)]
        if rule.from_hour is not None:
            evidence.append(
                Evidence(
                    "Time",
                    datetime.fromtimestamp(packet.ts).strftime("%H:%M"),
                    f"between {rule.from_hour}:00 and {rule.to_hour}:00",
                )
            )
        return Alert(
            kind="rule",
            key=f"rule:{rule.id}:{mac}",
            severity=Severity(rule.severity),
            title=rule.name,
            summary=f"{name} {action}.",
            ts=packet.ts,
            evidence=evidence,
            why="You asked to be told about this with a rule of your own.",
            benign=["The rule may be wider than you intended"],
            next_steps=[
                "Check whether you expected this.",
                "Change or switch off the rule on the Alert rules page.",
            ],
        )
