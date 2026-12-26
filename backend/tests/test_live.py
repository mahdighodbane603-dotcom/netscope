"""The real capture loop, with a stand-in for the network card."""

import time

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
