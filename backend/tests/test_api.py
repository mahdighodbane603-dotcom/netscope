"""The HTTP API and session handling, with a fake network card."""

import time
from itertools import chain, islice

import pytest
from fastapi.testclient import TestClient
from scapy.layers.l2 import ARP, Ether

from netscope import api, discovery
from netscope.api import create_app
from netscope.models import Device, RawFrame
from netscope.sources import live
from netscope.sources.demo import DemoNetwork
from netscope.sources.pcap import write_pcap
from netscope.store import DeviceStore

ROUTER, GUEST = "02:00:00:00:00:01", "02:00:00:00:00:66"
HEADERS = {"X-NetScope": "1"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(live, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(discovery, "own_addresses", lambda: {})
    app = create_app(tmp_path)
    with TestClient(app, base_url="http://127.0.0.1", headers=HEADERS) as c:
        yield c


def wait_for(client, condition, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = client.get("/api/state").json()
        if condition(state):
            return state
        time.sleep(0.05)
    pytest.fail(f"Timed out; last status: {state['status']} {state.get('error')}")


def arp_frame(ts, mac, ip):
    raw = bytes(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=mac, psrc=ip))
    return RawFrame(ts, raw, len(raw))


@pytest.fixture
def fake_card(monkeypatch):
    """A network card that delivers `frames`, then stays silent."""
    frames = []
    card = live.Interface("card0", "Test card", "10.0.0.5", "", True)
    monkeypatch.setattr(live, "list_interfaces", lambda: [card])

    def capture(_, stopped):
        yield list(frames)
        while not stopped():
            time.sleep(0.01)
            yield []

    monkeypatch.setattr(live, "capture", capture)
    return frames


class TestProtection:
    def test_changes_need_the_custom_header(self, client):
        assert client.post("/api/stop", headers={"X-NetScope": ""}).status_code == 200
        del client.headers["X-NetScope"]
        assert client.post("/api/stop").status_code == 403

    def test_foreign_host_names_are_refused(self, client):
        assert client.get("/api/state", headers={"Host": "evil.example"}).status_code == 400

    def test_security_headers(self, client):
        assert "default-src 'self'" in client.get("/").headers["Content-Security-Policy"]


class TestPcap:
    def upload(self, client, path, name="home.pcap"):
        return client.post("/api/pcap", params={"name": name}, content=path.read_bytes())

    def test_analysis_and_cleanup(self, client, tmp_path):
        path = tmp_path / "x.pcap"
        write_pcap(path, chain.from_iterable(islice(DemoNetwork(1_700_000_000).seconds(), 300)))
        assert self.upload(client, path).status_code == 202
        state = wait_for(client, lambda s: s["status"] == "finished")
        assert state["source"] == "home.pcap"
        assert [a["kind"] for a in state["alerts"]] == ["arp_spoof", "port_scan", "new_device"]
        assert sum(p["bytes"] for p in state["protocols"]) == state["bytes"]
        assert state["series"]["times"][0] == 1_700_000_000
        assert list(tmp_path.glob("*.upload")) == []

    def test_wrong_file(self, client, tmp_path):
        path = tmp_path / "x.pcap"
        path.write_text("not a capture")
        self.upload(client, path)
        state = wait_for(client, lambda s: s["status"] == "error")
        assert "not a PCAP" in state["error"]

    def test_empty_and_oversized(self, client, tmp_path, monkeypatch):
        assert client.post("/api/pcap", content=b"").status_code == 400
        monkeypatch.setattr(api, "MAX_UPLOAD", 10)
        assert client.post("/api/pcap", content=b"x" * 11).status_code == 413
        assert list(tmp_path.glob("*.upload")) == []


def test_idle_then_demo_with_history(client):
    assert client.get("/api/state").json() == {"mode": "idle", "status": "idle"}
    assert client.post("/api/demo").status_code == 202
    state = wait_for(client, lambda s: len(s.get("alerts", [])) >= 5)
    assert state["mode"] == "demo" and state["rate"] >= 0
    assert client.post("/api/stop").status_code == 200
    assert client.get("/api/state").json()["status"] == "stopped"


class TestLive:
    def test_inventory_and_names_survive_a_restart(self, client, fake_card):
        fake_card.append(arp_frame(time.time(), ROUTER, "10.0.0.1"))
        assert client.post("/api/live", json={"interface": "card0"}).status_code == 202
        state = wait_for(client, lambda s: s.get("devices"))
        assert state["devices"][0]["role"] == "gateway" and state["alerts"] == []
        assert client.put(f"/api/devices/{ROUTER}", json={"label": " My router "}).is_success

        # Second session: the router is known, so only the guest is new.
        fake_card.append(arp_frame(time.time(), GUEST, "10.0.0.66"))
        client.post("/api/live", json={"interface": "card0"})
        state = wait_for(client, lambda s: len(s.get("devices", [])) == 2)
        assert state["devices"][0]["label"] == "My router"
        assert [a["title"] for a in state["alerts"]] == [
            "New device joined: Private (randomised) address"
        ]

    def test_failure_is_reported(self, client, fake_card, monkeypatch):
        def broken(*_):
            raise live.CaptureError("No permission.")
            yield

        monkeypatch.setattr(live, "capture", broken)
        client.post("/api/live", json={"interface": "card0"})
        assert wait_for(client, lambda s: s["status"] == "error")["error"] == "No permission."

    def test_unknown_interface(self, client, fake_card):
        assert client.post("/api/live", json={"interface": "nope"}).status_code == 409


class TestDiscovery:
    @pytest.fixture(autouse=True)
    def network(self, monkeypatch):
        target = discovery.target_for("10.0.0.5", "", "255.255.255.0")
        monkeypatch.setattr(discovery, "current_target", lambda: target)
        monkeypatch.setattr(discovery, "scan", lambda _: [("10.0.0.1", ROUTER)])

    def test_works_without_capture(self, client):
        assert client.get("/api/discovery").json() == {"network": "10.0.0.0/24"}
        assert client.post("/api/discovery").json() == {"network": "10.0.0.0/24", "found": 1}
        state = client.get("/api/state").json()
        assert state["mode"] == "discovery" and state["devices"][0]["ips"] == ["10.0.0.1"]

    def test_real_devices_never_mix_with_demo(self, client):
        client.post("/api/demo")
        client.post("/api/discovery")
        state = client.get("/api/state").json()
        assert state["mode"] == "discovery" and len(state["devices"]) == 1


def test_review_and_unknown_ids(client, fake_card):
    now = time.time()
    fake_card += [arp_frame(now, ROUTER, "10.0.0.1"), arp_frame(now + 1, GUEST, "10.0.0.1")]
    client.post("/api/live", json={"interface": "card0"})
    alert = wait_for(client, lambda s: s.get("alerts"))["alerts"][0]
    assert alert["severity"] == "critical"
    assert client.put(f"/api/alerts/{alert['id']}", json={"reviewed": True}).is_success
    assert client.get("/api/state").json()["alerts"][0]["reviewed"] is True
    assert client.put("/api/alerts/999", json={"reviewed": True}).status_code == 404
    assert client.put(f"/api/devices/{GUEST[:-1]}9", json={"label": "x"}).status_code == 404
    assert client.put(f"/api/devices/{ROUTER}", json={"label": "x" * 61}).status_code == 422
    private = client.get("/api/state", params={"privacy": True})
    assert ROUTER not in private.text and "10.0.0.1" not in private.text


def test_store_keeps_first_seen_and_can_forget(tmp_path):
    store = DeviceStore(tmp_path / "d.db")
    store.save([Device(ROUTER, 100, 200)])
    store.save([Device(ROUTER, 150, 180, label="Router")])
    saved = store.load()[ROUTER]
    assert (saved.first_seen, saved.last_seen, saved.label) == (100, 200, "Router")
    store.forget_all()
    assert store.load() == {}
    store.close()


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
