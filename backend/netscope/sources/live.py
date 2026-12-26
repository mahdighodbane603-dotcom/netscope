"""Listens to a network interface. Receive-only: nothing here can send.

Promiscuous mode is off, so only traffic that already reaches this computer is
read: its own, plus broadcasts such as ARP.
"""

from __future__ import annotations

import re
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from threading import RLock

import psutil

from netscope import container
from netscope.models import ETHERNET, RawFrame

_BATCH_SECONDS = 0.25
_BATCH_FRAMES = 2000
_interfaces = RLock()  # Scapy's list is empty for a moment while it reloads


class CaptureError(RuntimeError):
    """Capture cannot start or stopped working. The message is shown to the user."""


@dataclass(frozen=True)
class Interface:
    id: str
    name: str
    ip: str
    mac: str
    recommended: bool
    kind: str = "other"  # wifi | ethernet | virtual | loopback | other
    connected: bool = True
    bytes_total: int = 0  # since the system started; two readings give the speed


_KINDS = (
    ("loopback", re.compile(r"loopback|^lo\d*$", re.I)),
    ("virtual", re.compile(
        r"virtual|vmware|hyper-v|vethernet|wsl|docker|vpn|wireguard|tailscale|zerotier|bluetooth"
        r"|\btap\b|^(?:tap|tun|utun|veth|br-|virbr|docker|wg|awdl|llw|bridge)", re.I,
    )),
    ("wifi", re.compile(r"wi-?fi|wireless|wlan|802\.11|airport|^wl", re.I)),
    ("ethernet", re.compile(r"ethernet|gigabit|\bgbe\b|^(?:eth|en)[\dopsx]", re.I)),
)  # fmt: skip


def kind_of(name: str, description: str) -> str:
    """A guess from the names the system gives; only used for an icon and a hint."""
    for kind, pattern in _KINDS:
        if pattern.search(description) or pattern.search(name):
            return kind
    return "other"


def list_interfaces() -> list[Interface]:
    from scapy.all import conf

    if container.own_network:
        return []
    default = getattr(conf.iface, "name", str(conf.iface))
    counters = psutil.net_io_counters(pernic=True)
    states = psutil.net_if_stats()
    found = []
    with _interfaces:
        cards = list(conf.ifaces.values())
    for nic in cards:
        if not (nic.is_valid() and nic.ip):
            continue
        io, state = counters.get(nic.name), states.get(nic.name)
        found.append(
            Interface(
                id=nic.name,
                name=nic.description or nic.name,
                ip=nic.ip or "",
                mac=(nic.mac or "").lower(),
                recommended=nic.name == default,
                kind=kind_of(nic.name, nic.description or ""),
                connected=state.isup if state else True,
                bytes_total=io.bytes_sent + io.bytes_recv if io else 0,
            )
        )
    return sorted(
        found, key=lambda i: (not i.recommended, not i.connected, i.kind == "loopback", i.name)
    )


def refresh_interfaces() -> None:
    """Notices adapters that were connected after NetScope started."""
    from scapy.all import conf

    with _interfaces:
        conf.ifaces.reload()
        conf.route.resync()


def capture_problem() -> str:
    """Why live capture cannot work here, as far as that is known without trying."""
    from scapy.all import conf

    if container.own_network:
        return container.NO_NETWORK
    if sys.platform == "win32" and not conf.use_pcap:
        return _explain(OSError("pcap"))
    return ""


def default_gateway() -> str:
    from scapy.all import conf

    gateway = conf.route.route("0.0.0.0", verbose=0)[2]
    return "" if gateway == "0.0.0.0" else gateway


def capture(interface_id: str, stopped: Callable[[], bool]) -> Iterator[list[RawFrame]]:
    """Yields batches several times a second, empty ones included, until stopped."""
    from scapy.all import conf

    if interface_id not in {i.id for i in list_interfaces()}:
        raise CaptureError("That network interface is no longer available.")
    try:
        sock = conf.L2listen(iface=interface_id, promisc=False)
    except Exception as error:  # Scapy raises many types here, depending on the system
        raise CaptureError(_explain(error)) from error

    linktype = conf.l2types.layer2num.get(getattr(sock, "LL", None), ETHERNET)
    try:
        while not stopped():
            yield _read_batch(sock, linktype, wait_with_select=not conf.use_pcap)
    except OSError as error:
        raise CaptureError(f"Capture stopped: {error}") from error
    finally:
        sock.close()


def _read_batch(sock, linktype: int, wait_with_select: bool) -> list[RawFrame]:
    batch: list[RawFrame] = []
    deadline = time.monotonic() + _BATCH_SECONDS
    while len(batch) < _BATCH_FRAMES and (left := deadline - time.monotonic()) > 0:
        # libpcap reads time out by themselves; plain Linux sockets would block.
        if wait_with_select and not sock.select([sock], left):
            break
        _, data, ts = sock.recv_raw()
        if data:
            batch.append(RawFrame(float(ts or time.time()), bytes(data), len(data), linktype))
    return batch


def _explain(error: Exception) -> str:
    text = str(error)
    if isinstance(error, PermissionError) or "ermission" in text or "Access" in text:
        return (
            "This account may not capture traffic. Run NetScope as administrator (Windows) "
            "or with sudo (Linux and macOS), or use demo mode or a PCAP file."
        )
    if sys.platform == "win32" and ("pcap" in text.lower() or "winpcap" in text.lower()):
        return (
            "Npcap is needed for live capture on Windows. Install it from https://npcap.com, "
            "or use demo mode or a PCAP file."
        )
    return f"Could not open the network interface: {text}"
