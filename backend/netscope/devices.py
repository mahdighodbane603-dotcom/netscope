"""Inventory of devices on the local network, built from what they send."""

from __future__ import annotations

from netscope.detectors.new_device import lan_identity
from netscope.models import Device, Packet
from netscope.netutil import is_device_mac, is_group_address, is_local, vendor_of

_MAX_DEVICES = 2000
_MAX_IPS = 8


class DeviceRegistry:
    def __init__(self, gateway_ip: str = "", own_macs: frozenset[str] = frozenset()) -> None:
        self.devices: dict[str, Device] = {}
        self.remembered: dict[str, Device] = {}  # names from earlier sessions
        self.gateway_ip = gateway_ip
        self.gateway_mac = ""
        self._own_macs = own_macs

    def observe(self, packet: Packet) -> None:
        # A frame from a public IPv4 address was handed over by the router.
        # IPv6 is skipped: home devices use public IPv6 addresses themselves.
        if (
            not self.gateway_mac
            and packet.src_ip
            and ":" not in packet.src_ip
            and not is_group_address(packet.src_ip)
            and not is_local(packet.src_ip)
            and is_device_mac(packet.src_mac)
        ):
            self.gateway_mac = packet.src_mac
            self._refresh_gateway()

        identity = lan_identity(packet)
        if identity:
            self.observe_neighbour(*identity, packet.ts)
        sender = self.devices.get(packet.src_mac)
        if sender:
            sender.bytes_sent += packet.length
            sender.last_seen = max(sender.last_seen, packet.ts)
            # The router can hand on names of others, but only DHCP tells its own.
            if packet.device_name and (sender.mac != self.gateway_mac or not sender.hostname):
                sender.hostname = packet.device_name
        receiver = self.devices.get(packet.dst_mac)
        if receiver:
            receiver.bytes_received += packet.length

    def observe_neighbour(self, mac: str, ip: str, ts: float) -> None:
        device = self.devices.get(mac)
        if device is None:
            if len(self.devices) >= _MAX_DEVICES:
                return
            device = self.devices[mac] = Device(mac, ts, ts, vendor=vendor_of(mac))
            if mac in self._own_macs:
                device.role = "this device"
            if mac in self.remembered:
                past = self.remembered[mac]
                device.label, device.hostname = past.label, past.hostname
                device.first_seen, device.trusted = past.first_seen, past.trusted
        device.last_seen = max(device.last_seen, ts)
        if ip and ip not in device.ips and len(device.ips) < _MAX_IPS:
            device.ips.append(ip)
            if ip == self.gateway_ip and not self.gateway_mac:
                self.gateway_mac = mac
            self._refresh_gateway()

    def _refresh_gateway(self) -> None:
        device = self.devices.get(self.gateway_mac)
        if device is None:
            return
        device.role = "gateway"
        if not self.gateway_ip:
            self.gateway_ip = next((ip for ip in device.ips if ":" not in ip), "")

    def name_of(self, mac: str) -> str:
        """For alert texts."""
        device = self.devices.get(mac)
        if device is None:
            return mac or "An unknown device"
        return device.label or device.hostname or (device.ips[0] if device.ips else mac)

    def is_gateway_mac(self, mac: str) -> bool:
        return bool(mac) and mac == self.gateway_mac

    def is_gateway(self, ip: str) -> bool:
        return bool(ip) and ip == self.gateway_ip
