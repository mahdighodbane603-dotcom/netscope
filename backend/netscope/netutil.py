"""Small address helpers. Cached because they run for every packet."""

from __future__ import annotations

import ipaddress
from functools import lru_cache

# Deliberately not `ipaddress.is_private`: that also covers documentation ranges
# (used for "internet" hosts in demo mode) and other special blocks.
_LOCAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "fe80::/10",
        "fc00::/7",
        "::1/128",
    )
]


@lru_cache(maxsize=16384)
def is_local(ip: str) -> bool:
    if ip.count(".") == 3 and ":" not in ip:  # nearly all of them, and much faster this way
        first, second, _, _ = ip.split(".")
        return (
            first in ("10", "127")
            or (first == "192" and second == "168")
            or (first == "169" and second == "254")
            or (first == "172" and second.isdecimal() and 16 <= int(second) <= 31)
        )
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in net for net in _LOCAL_NETWORKS if net.version == address.version)


@lru_cache(maxsize=16384)
def is_group_address(ip: str) -> bool:
    """Multicast, broadcast or unspecified: not one specific host."""
    if ip.count(".") == 3 and ":" not in ip:
        # Only a local network can use .255 as its broadcast address; on the internet
        # it is an ordinary host.
        first = ip.partition(".")[0]
        return (
            (first.isdecimal() and 224 <= int(first) <= 239)
            or ip in ("0.0.0.0", "255.255.255.255")
            or (ip.endswith(".255") and is_local(ip))
        )
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return address.is_multicast or address.is_unspecified


@lru_cache(maxsize=4096)
def is_device_mac(mac: str) -> bool:
    """True for a MAC that identifies one network card."""
    if len(mac) != 17 or mac == "00:00:00:00:00:00":
        return False
    return not int(mac[:2], 16) & 0x01  # lowest bit set means multicast/broadcast


def is_randomised_mac(mac: str) -> bool:
    """Phones use 'locally administered' addresses to avoid being tracked."""
    return bool(int(mac[:2], 16) & 0x02)


@lru_cache(maxsize=4096)
def vendor_of(mac: str) -> str:
    if not is_device_mac(mac):
        return ""
    if is_randomised_mac(mac):
        return "Private (randomised) address"
    from scapy.config import conf  # ships the public IEEE vendor list

    name = conf.manufdb.lookup(mac)[1]
    return "" if name.lower() == mac.lower() else name


def format_rate(bytes_per_second: float) -> str:
    bits = bytes_per_second * 8
    for unit in ("bit/s", "kbit/s", "Mbit/s"):
        if bits < 1000:
            return f"{bits:.3g} {unit}" if bits < 100 else f"{bits:.0f} {unit}"
        bits /= 1000
    return f"{bits:.3g} Gbit/s"
