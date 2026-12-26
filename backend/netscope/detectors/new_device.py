"""Raises an alert when a MAC address appears for the first time."""

from __future__ import annotations

from collections.abc import Iterable

from netscope.config import Thresholds
from netscope.models import Alert, Evidence, Packet, Severity
from netscope.netutil import is_device_mac, is_local, vendor_of

_MAX_NEW = 2000  # more is a flood of forged addresses, not a network


def lan_identity(packet: Packet) -> tuple[str, str] | None:
    """The (MAC, IP) a packet proves is on the local network, if any."""
    if packet.arp and is_device_mac(packet.arp.sender_mac):
        ip = packet.arp.sender_ip
        return packet.arp.sender_mac, "" if ip == "0.0.0.0" else ip
    if is_device_mac(packet.src_mac):
        if is_local(packet.src_ip):
            return packet.src_mac, packet.src_ip
        if packet.src_ip == "0.0.0.0":  # asking DHCP for its first address
            return packet.src_mac, ""
    return None


class NewDeviceDetector:
    def __init__(self, thresholds: Thresholds, known: Iterable[str] = ()) -> None:
        self._known = set(known)
        # With an inventory from earlier sessions there is nothing to learn.
        self._learning = 0.0 if self._known else thresholds.learning_seconds
        self._known_at_start = len(self._known)
        self._first_ts: float | None = None

    def inspect(self, packet: Packet) -> Iterable[Alert]:
        if self._first_ts is None:
            self._first_ts = packet.ts
        identity = lan_identity(packet)
        if identity:
            yield from self.observe(*identity, packet.ts)

    def observe(self, mac: str, ip: str, ts: float) -> Iterable[Alert]:
        """Also called for devices found by a network scan."""
        if mac in self._known or len(self._known) >= self._known_at_start + _MAX_NEW:
            return
        self._known.add(mac)
        if self._first_ts is None:
            self._first_ts = ts
        elapsed = ts - self._first_ts
        if elapsed < self._learning:
            return
        vendor = vendor_of(mac) or "Unknown"
        yield Alert(
            kind="new_device",
            key=f"new_device:{mac}",
            severity=Severity.INFO,
            title=f"New device joined: {vendor}" if vendor != "Unknown" else "New device joined",
            summary=f"{mac} appeared{f' as {ip}' if ip else ''} and has not been seen before.",
            ts=ts,
            evidence=[
                Evidence("MAC address", mac, "not in the known-device list"),
                Evidence("Manufacturer", vendor),
                Evidence("IP address", ip or "none yet"),
                Evidence("Devices already known", str(len(self._known) - 1)),
            ],
            why="Knowing what is connected is the first step in securing a network. "
            "An unexpected device may be using your Wi-Fi without permission.",
            benign=[
                "A guest, or a new phone, TV or smart-home gadget",
                "A phone that changed its randomised Wi-Fi address",
            ],
            next_steps=[
                "Check whether you recognise the manufacturer or IP address.",
                "If it is yours, give it a name on the Devices page.",
                "If not, look it up in your router and change the Wi-Fi password.",
            ],
        )
