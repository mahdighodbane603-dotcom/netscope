"""Listens to a network interface. Receive-only: nothing here can send.

Promiscuous mode is off, so only traffic that already reaches this computer is
read: its own, plus broadcasts such as ARP.
"""

from __future__ import annotations

import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from netscope.models import ETHERNET, RawFrame

_BATCH_SECONDS = 0.25
_BATCH_FRAMES = 2000


class CaptureError(RuntimeError):
    """Capture cannot start or stopped working. The message is shown to the user."""


@dataclass(frozen=True)
class Interface:
    id: str
    name: str
    ip: str
    mac: str
    recommended: bool


def list_interfaces() -> list[Interface]:
    from scapy.all import conf

    default = getattr(conf.iface, "name", str(conf.iface))
    found = [
        Interface(
            id=nic.name,
            name=nic.description or nic.name,
            ip=nic.ip or "",
            mac=(nic.mac or "").lower(),
            recommended=nic.name == default,
        )
        for nic in conf.ifaces.values()
        if nic.is_valid() and nic.ip
    ]
    return sorted(found, key=lambda i: (not i.recommended, i.ip.startswith("127."), i.name))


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
