"""Notices when an IP address suddenly belongs to a different network card."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from netscope.config import Thresholds
from netscope.detectors.window import SlidingSet
from netscope.models import Alert, Evidence, Packet, Severity
from netscope.netutil import is_device_mac, vendor_of

_MAX_BINDINGS = 10_000


@dataclass
class _Binding:
    first_mac: str
    mac: str
    last_seen: float
    flaps: SlidingSet = field(repr=False)


class ArpSpoofDetector:
    def __init__(self, thresholds: Thresholds, is_gateway: Callable[[str], bool]) -> None:
        self._t = thresholds
        self._is_gateway = is_gateway
        self._bindings: OrderedDict[str, _Binding] = OrderedDict()

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        arp = packet.arp
        # 0.0.0.0 is an address probe: the sender does not claim anything yet.
        if arp is None or arp.sender_ip == "0.0.0.0" or not is_device_mac(arp.sender_mac):
            return
        binding = self._bindings.get(arp.sender_ip)
        if binding is None:
            self._bindings[arp.sender_ip] = _Binding(
                arp.sender_mac, arp.sender_mac, packet.ts, SlidingSet(self._t.arp_flap_window)
            )
            if len(self._bindings) > _MAX_BINDINGS:
                self._bindings.popitem(last=False)
            return

        if arp.sender_mac == binding.mac:
            binding.last_seen = packet.ts
            return

        silence = max(packet.ts - binding.last_seen, 0)
        previous, binding.mac, binding.last_seen = binding.mac, arp.sender_mac, packet.ts
        binding.flaps.add(packet.ts, packet.ts)
        gateway = self._is_gateway(arp.sender_ip)
        if silence > self._t.arp_active_seconds and not gateway:
            # The old owner left some time ago: an address being reused normally.
            binding.first_mac = arp.sender_mac
            return
        yield self._alert(packet, binding, previous, silence, gateway)

    def _alert(
        self, packet: Packet, binding: _Binding, previous: str, silence: float, gateway: bool
    ) -> Alert:
        arp = packet.arp
        ip = arp.sender_ip
        other = arp.sender_mac if arp.sender_mac != binding.first_mac else previous
        evidence = [
            Evidence("First seen owner", _describe(binding.first_mac)),
            Evidence("Also claimed by", _describe(other), "one MAC per IP address"),
            Evidence(
                "Previous owner last active",
                f"{silence:.0f} s earlier",
                f"suspicious below {self._t.arp_active_seconds:.0f} s",
            ),
            Evidence("Ownership changes in 5 min", str(len(binding.flaps))),
            Evidence("Address is the gateway", "yes" if gateway else "no"),
        ]
        if packet.src_mac and packet.src_mac != arp.sender_mac:
            evidence.append(
                Evidence("Frame really sent by", packet.src_mac, "should match the claimed MAC")
            )
        role = "your router's address" if gateway else "the same address"
        return Alert(
            kind="arp_spoof",
            key=f"arp_spoof:{ip}",
            severity=Severity.CRITICAL if gateway else Severity.HIGH,
            title=f"Two devices claim {ip}",
            summary=f"{other} is announcing {role} ({ip}), which belonged to "
            f"{binding.first_mac}. This is what ARP spoofing looks like.",
            ts=packet.ts,
            evidence=evidence,
            why="ARP has no authentication. By claiming someone else's IP address, an attacker "
            "receives traffic meant for that device and can read or change it. Claiming the "
            "router's address exposes everything a victim sends to the internet.",
            benign=[
                "Two devices set to the same IP address by mistake",
                "A router replaced or failing over to a backup unit",
                "A laptop switching between cable and Wi-Fi with the same address",
            ],
            next_steps=[
                f"Compare both MAC addresses with the label on the device that owns {ip}.",
                "Avoid logging in to anything sensitive until it is explained.",
                "Find and disconnect the device with the unexpected MAC address.",
            ],
        )


def _describe(mac: str) -> str:
    vendor = vendor_of(mac)
    return f"{mac} ({vendor})" if vendor else mac
