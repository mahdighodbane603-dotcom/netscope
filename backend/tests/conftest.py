import os
import time

import pytest
from fastapi.testclient import TestClient
from scapy.layers.l2 import ARP, Ether

from netscope import discovery
from netscope.api import create_app
from netscope.db import Database, Repository
from netscope.models import RawFrame
from netscope.sources import live

TOKEN = "test-token"


@pytest.hookimpl(trylast=True)
def pytest_runtest_logreport(report):
    """On GitHub, shows a failure on the page of the run, where no login is needed."""
    if report.failed and "GITHUB_ACTIONS" in os.environ and "PYTEST_XDIST_WORKER" not in os.environ:
        text = report.longreprtext[-1500:].replace("%", "%25").replace("\n", "%0A")
        print(f"\n::error file={report.location[0]},title={report.nodeid}::{text}", flush=True)


@pytest.fixture
def repository(tmp_path):
    database = Database(tmp_path / "test.db")
    yield Repository(database)
    database.close()


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Never ask the computer running the tests about its real network.
    monkeypatch.setattr(live, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(discovery, "own_addresses", lambda: {})
    app = create_app(tmp_path, TOKEN, tmp_path / ".env")
    headers = {"Authorization": f"Bearer {TOKEN}"}
    with TestClient(app, base_url="http://127.0.0.1", headers=headers) as c:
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
