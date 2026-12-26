"""Finds devices on the local network with the operating system's own tools.

It pings every address of the subnet and then reads the system's ARP table.
Even devices that ignore pings show up, because the computer has to resolve
their MAC address first. No packets are crafted and no extra rights are needed.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import psutil

from netscope import container
from netscope.netutil import is_device_mac, is_local

_IP = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_MAC = re.compile(r"(?<![\w:-])([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})(?![\w:-])", re.I)
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class DiscoveryError(RuntimeError):
    """Shown to the user as is."""


@dataclass(frozen=True)
class Target:
    own_ip: str
    own_mac: str
    network: ipaddress.IPv4Network


def own_addresses() -> dict[str, tuple[str, str]]:
    """IPv4 address -> (MAC, netmask) for every interface of this computer."""
    result = {}
    for addresses in psutil.net_if_addrs().values():
        mac = next((a.address for a in addresses if a.family == psutil.AF_LINK), "")
        for a in addresses:
            if a.family == socket.AF_INET:
                result[a.address] = (normalise_mac(mac), a.netmask or "255.255.255.0")
    return result


def target_for(own_ip: str, own_mac: str, netmask: str) -> Target:
    """The subnet to scan: private only, and never larger than a /24."""
    if not is_local(own_ip) or own_ip.startswith(("127.", "169.254.")):
        raise DiscoveryError("Not connected to a private network, so there is nothing to scan.")
    network = ipaddress.ip_network(f"{own_ip}/{netmask}", strict=False)
    if network.prefixlen < 24:
        network = ipaddress.ip_network(f"{own_ip}/24", strict=False)
    return Target(own_ip, own_mac, network)


def current_target(own_ip: str = "") -> Target:
    """The network of the adapter with `own_ip`, or the one behind the default route."""
    if container.own_network:
        raise DiscoveryError(container.NO_NETWORK)
    own_ip = own_ip or _default_address()
    mac, netmask = own_addresses().get(own_ip, ("", "255.255.255.0"))
    return target_for(own_ip, mac, netmask)


def _default_address() -> str:
    """Connecting a UDP socket only asks the system which address it would use;
    nothing is transmitted."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        except OSError as error:
            raise DiscoveryError("This computer is not connected to a network.") from error


def scan(target: Target) -> list[tuple[str, str]]:
    """Returns (IP, MAC) for every device found, this computer included."""
    others = [str(ip) for ip in target.network.hosts() if str(ip) != target.own_ip]
    with ThreadPoolExecutor(max_workers=64) as pool:
        list(pool.map(_ping, others))
    found = [n for n in read_neighbours() if ipaddress.ip_address(n[0]) in target.network]
    if target.own_mac:
        found.append((target.own_ip, target.own_mac))
    return found


def system_tool(name: str) -> str:
    """The full path of a tool that ships with the system.

    Windows also looks in the current folder, so a bare name could start a
    planted program. There, only the system folder is accepted.
    """
    if sys.platform == "win32":
        return str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / f"{name}.exe")
    return shutil.which(name, path="/usr/bin:/bin:/usr/sbin:/sbin") or name


def _ping(ip: str) -> None:
    ping = system_tool("ping")
    if sys.platform == "win32":
        command = [ping, "-n", "1", "-w", "500", ip]
    elif sys.platform == "darwin":
        command = [ping, "-c", "1", "-W", "500", ip]
    else:
        command = [ping, "-c", "1", "-W", "1", ip]
    # The ARP table holds the result, so a missing reply is not a failure.
    try:
        subprocess.run(command, capture_output=True, timeout=5, creationflags=_NO_WINDOW)
    except subprocess.TimeoutExpired:
        pass
    except OSError as error:
        raise DiscoveryError("The system 'ping' command is not available.") from error


def read_neighbours() -> list[tuple[str, str]]:
    linux = sys.platform.startswith("linux")
    command = [system_tool("ip"), "neigh"] if linux else [system_tool("arp"), "-a"]
    try:
        output = subprocess.run(
            command, capture_output=True, timeout=10, creationflags=_NO_WINDOW
        ).stdout
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DiscoveryError(f"Could not run '{command[0]}'.") from error
    return parse_neighbours(output.decode(errors="replace"))


def parse_neighbours(text: str) -> list[tuple[str, str]]:
    """Reads `arp -a` or `ip neigh`. Only looks for addresses, because the words
    around them depend on the system and its language."""
    found = []
    for line in text.splitlines():
        ip, mac = _IP.search(line), _MAC.search(line)
        if ip and mac and is_device_mac(address := normalise_mac(mac[1])) and is_local(ip[1]):
            found.append((ip[1], address))
    return found


def normalise_mac(mac: str) -> str:
    """'AA-B-..' -> 'aa:0b:..' (macOS leaves out leading zeros)."""
    parts = re.split(r"[:-]", mac.lower())
    return ":".join(p.zfill(2) for p in parts) if len(parts) == 6 else ""
