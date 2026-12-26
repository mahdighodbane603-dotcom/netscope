"""The real capture loop, with a stand-in for the network card."""

import time

import pytest
from scapy.layers.l2 import Ether

from netscope.sources import live


def test_capture_reads_until_stopped(monkeypatch):
    """The real capture loop, with a stand-in for Scapy's socket."""
    from scapy.all import conf

    class Socket:
        LL, closed = Ether, False
        sent = 0

        def recv_raw(self):
            self.sent += 1
            time.sleep(0.001)
            return (Ether, b"x" * 60, 5.0) if self.sent <= 3 else (None, None, None)

        @staticmethod
        def select(sockets, _):
            return sockets

        def close(self):
            Socket.closed = True

    seen = {}

    def listen(iface, promisc):
        seen.update(iface=iface, promisc=promisc)
        return Socket()

    monkeypatch.setattr(conf, "L2listen", listen)
    monkeypatch.setattr(
        live, "list_interfaces", lambda: [live.Interface("c", "c", "10.0.0.1", "", True)]
    )
    turns = iter([False, True])
    batches = list(live.capture("c", lambda: next(turns)))
    assert [f.ts for f in batches[0]] == [5.0] * 3
    assert seen == {"iface": "c", "promisc": False} and Socket.closed


@pytest.mark.parametrize(
    ("name", "description", "kind"),
    [
        ("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", "wifi"),
        ("Ethernet", "Realtek PCIe GbE Family Controller", "ethernet"),
        ("Ethernet 2", "VirtualBox Host-Only Ethernet Adapter", "virtual"),
        ("Loopback Pseudo-Interface 1", "Software Loopback Interface 1", "loopback"),
        ("lo", "lo", "loopback"),
        ("enp3s0", "enp3s0", "ethernet"),
        ("wlp2s0", "wlp2s0", "wifi"),
        ("docker0", "docker0", "virtual"),
        ("ppp0", "ppp0", "other"),
    ],
)
def test_adapter_kinds(name, description, kind):
    assert live.kind_of(name, description) == kind


def test_adapters_never_disappear_while_they_are_refreshed(monkeypatch):
    """Scapy empties its list before it fills it again."""
    from threading import Thread

    from scapy.all import conf

    before = {i.id for i in live.list_interfaces()}
    original = type(conf.ifaces).reload

    def slow(self):
        saved = dict(self.data)
        self.data.clear()
        time.sleep(0.2)
        self.data.update(saved)

    monkeypatch.setattr(type(conf.ifaces), "reload", slow)
    refresh = Thread(target=live.refresh_interfaces)
    refresh.start()
    time.sleep(0.05)
    assert {i.id for i in live.list_interfaces()} == before
    refresh.join()
    monkeypatch.setattr(type(conf.ifaces), "reload", original)
