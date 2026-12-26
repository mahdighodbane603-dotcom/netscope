"""REST and WebSocket interface, from request to database."""

import time
from itertools import chain, islice

import pytest
from starlette.websockets import WebSocketDisconnect

from conftest import TOKEN, arp_frame, wait_for
from netscope import discovery
from netscope.api import routes
from netscope.sources import live
from netscope.sources.demo import DemoNetwork
from netscope.sources.pcap import write_pcap

ROUTER, GUEST = "02:00:00:00:00:01", "02:00:00:00:00:66"
LIVE = {"mode": "live", "interface": "card0"}
SOCKET = "ws://127.0.0.1/api/ws"
ORIGIN = {"Origin": "http://127.0.0.1"}


def upload(client, content, name="home.pcap"):
    return client.post("/api/sessions/pcap", params={"name": name}, content=content)


@pytest.fixture(scope="module")
def demo_pcap(tmp_path_factory):
    path = tmp_path_factory.mktemp("pcap") / "demo.pcap"
    write_pcap(path, chain.from_iterable(islice(DemoNetwork(1_700_000_000).seconds(), 300)))
    return path.read_bytes()


@pytest.fixture
def imported(client, demo_pcap):
    """The id of a finished PCAP session."""
    session_id = upload(client, demo_pcap).json()["session_id"]
    wait_for(client, lambda s: s["status"] == "finished")
    # The status changes just before the last write; stopping waits for it.
    client.post("/api/sessions/current/stop")
    return session_id


class TestAccess:
    def test_every_endpoint_needs_the_token(self, client):
        paths = client.app.openapi()["paths"]
        assert len(paths) >= 14
        for path, methods in paths.items():
            url = (
                path.replace("{session_id}", "1").replace("{number}", "1").replace("{mac}", ROUTER)
            )
            for method in methods:
                for headers in ({"Authorization": ""}, {"Authorization": "Bearer wrong"}):
                    response = client.request(method, url, headers=headers)
                    assert response.status_code == 401, f"{method} {path}"

    def test_foreign_host_names_are_refused(self, client):
        assert client.get("/api/state", headers={"Host": "evil.example"}).status_code == 400

    def test_page_loads_without_token_but_with_security_headers(self, client):
        response = client.get("/", headers={"Authorization": ""})
        assert response.status_code == 200 and TOKEN not in response.text
        assert "default-src 'self'" in response.headers["Content-Security-Policy"]

    def test_no_cross_origin_permission_is_given(self, client):
        response = client.get("/api/state", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in response.headers

    def test_files_outside_the_frontend_are_not_served(self, client):
        for path in ("/../pyproject.toml", "/%2e%2e/pyproject.toml", "/..%5cpyproject.toml"):
            assert client.get(path).status_code == 404


class TestWebSocket:
    def test_pushes_states_and_accepts_new_options(self, client, fake_card):
        fake_card.append(arp_frame(time.time(), ROUTER, "10.0.0.1"))
        client.post("/api/sessions", json=LIVE)
        wait_for(client, lambda s: s.get("devices"))
        with client.websocket_connect(SOCKET, headers=ORIGIN) as ws:
            ws.send_json({"token": TOKEN})
            assert ws.receive_json()["devices"][0]["mac"] == ROUTER
            ws.send_json({"privacy": True})
            assert ws.receive_json()["devices"][0]["mac"].startswith("MAC-")
            ws.send_json({"window": "all"})
            with pytest.raises(WebSocketDisconnect):
                ws.receive_json()

    @pytest.mark.parametrize("message", ['{"token": "wrong"}', "{}", "not json", "[]"])
    def test_needs_the_token(self, client, message):
        with client.websocket_connect(SOCKET, headers=ORIGIN) as ws:
            ws.send_text(message)
            with pytest.raises(WebSocketDisconnect) as closed:
                ws.receive_json()
            assert closed.value.code == 1008

    @pytest.mark.parametrize("headers", [{}, {"Origin": "http://evil.example"}])
    def test_other_origins_are_refused(self, client, headers):
        with (
            pytest.raises(WebSocketDisconnect) as refused,
            client.websocket_connect(SOCKET, headers=headers),
        ):
            pass
        assert refused.value.code == 1008


class TestPcapImport:
    def test_results_are_stored_and_the_file_is_not(self, client, imported, tmp_path):
        session = client.get(f"/api/sessions/{imported}").json()
        assert (session["mode"], session["source"]) == ("pcap", "home.pcap")
        assert session["status"] == "finished" and session["packets"] > 1000
        assert session["first_packet_at"] == pytest.approx(1_700_000_000, abs=2)
        assert (session["devices"], session["alerts"]) == (10, 3)
        alerts = client.get(f"/api/sessions/{imported}/alerts").json()
        assert [a["kind"] for a in alerts] == ["arp_spoof", "port_scan", "new_device"]
        assert alerts[0]["evidence"] and alerts[0]["next_steps"]
        assert list(tmp_path.glob("*.upload")) == []

    def test_stored_connections_add_up_to_the_traffic(self, client, imported):
        page = client.get(f"/api/sessions/{imported}/connections", params={"limit": 500}).json()
        state = client.get("/api/state").json()
        arp = next(p["bytes"] for p in state["protocols"] if p["protocol"] == "ARP")
        assert page["total"] == len(page["items"]) <= 500
        total = sum(c["bytes_sent"] + c["bytes_received"] for c in page["items"])
        assert total == state["bytes"] - arp  # ARP has no IP addresses

    def test_search_sort_and_paging(self, client, imported):
        url = f"/api/sessions/{imported}/connections"
        smb = client.get(url, params={"search": "445"}).json()
        assert {c["service"] for c in smb["items"]} >= {"SMB"}
        first = client.get(url, params={"limit": 3}).json()["items"]
        rest = client.get(url, params={"limit": 3, "offset": 2}).json()["items"]
        assert first[2] == rest[0]
        dns = client.get(f"/api/sessions/{imported}/dns", params={"search": "%"}).json()
        assert dns["total"] == 0  # wildcards are taken literally

    @pytest.mark.parametrize("content", [b"", b"abc", b"GIF89a" + bytes(100), b"\x1f\x8b" * 50])
    def test_other_files_are_rejected_at_once(self, client, content, tmp_path):
        assert upload(client, content).status_code == 415
        assert client.get("/api/sessions").json()["total"] == 0
        assert list(tmp_path.glob("*.upload")) == []

    def test_too_large(self, client, demo_pcap, monkeypatch, tmp_path):
        monkeypatch.setattr(routes, "MAX_UPLOAD", 1000)
        assert upload(client, demo_pcap).status_code == 413
        # Without a Content-Length the limit applies while receiving.
        assert upload(client, iter([demo_pcap[:600], demo_pcap[600:1200]])).status_code == 413
        assert list(tmp_path.glob("*.upload")) == []

    def test_damaged_body_ends_in_a_clear_error(self, client, demo_pcap, tmp_path):
        assert upload(client, demo_pcap[:10]).status_code == 201
        assert "damaged" in wait_for(client, lambda s: s["status"] == "error")["error"]
        client.post("/api/sessions/current/stop")
        assert list(tmp_path.glob("*.upload")) == []

    def test_one_upload_at_a_time(self, client, demo_pcap):
        client.portal.call(client.app.state.upload.acquire)
        assert upload(client, demo_pcap).status_code == 409
        client.portal.call(client.app.state.upload.release)
        assert upload(client, demo_pcap).status_code == 201

    def test_file_name_is_cleaned(self, client, demo_pcap):
        session_id = upload(client, demo_pcap, name='../<img src="x">.pcap').json()["session_id"]
        source = client.get(f"/api/sessions/{session_id}").json()["source"]
        assert not set('/<>"=') & set(source)


class TestInputValidation:
    @pytest.mark.parametrize(
        "body", [{}, {"mode": "x"}, {"mode": "live"}, {"mode": "demo", "extra": 1}, []]
    )
    def test_start(self, client, body):
        assert client.post("/api/sessions", json=body).status_code == 422

    @pytest.mark.parametrize("days", [-1, 3651, "many", None])
    def test_retention(self, client, days):
        assert client.put("/api/settings", json={"retention_days": days}).status_code == 422
        assert client.get("/api/settings").json() == {"retention_days": 30, "packet_hours": 24}

    def test_paging_sorting_and_ids(self, client, imported):
        url = f"/api/sessions/{imported}/connections"
        for bad in ({"limit": 0}, {"limit": 501}, {"offset": -1}, {"sort": "id; DROP TABLE x"}):
            assert client.get(url, params=bad).status_code == 422
        for missing in (0, -1, 999, 2**70):
            assert client.get(f"/api/sessions/{missing}").status_code == 404
        assert client.put("/api/devices/nonsense", json={"label": "x"}).status_code == 422
        assert client.put(f"/api/devices/{ROUTER}", json={"label": "x" * 61}).status_code == 422
        assert client.put(f"/api/devices/{ROUTER}", json={"label": "x"}).status_code == 404


def test_interfaces_show_what_they_carry(client, monkeypatch):
    cards = [live.Interface("w", "Card", "10.0.0.5", "", True, "wifi", True, 1234)]
    monkeypatch.setattr(live, "list_interfaces", lambda: cards)
    assert client.get("/api/interfaces").json()[0] == {
        "id": "w", "name": "Card", "recommended": True, "kind": "wifi", "connected": True,
        "ip": "10.0.0.5", "bytes_total": 1234,
    }  # fmt: skip
    assert client.get("/api/interfaces", params={"privacy": True}).json()[0]["ip"] != "10.0.0.5"


def test_idle_then_demo_with_history(client):
    assert client.get("/api/state").json() == {"mode": "idle", "status": "idle"}
    session_id = client.post("/api/sessions", json={"mode": "demo"}).json()["session_id"]
    state = wait_for(client, lambda s: len(s.get("alerts", [])) >= 5)
    assert state["mode"] == "demo" and state["session_id"] == session_id
    client.post("/api/sessions/current/stop")
    session = client.get(f"/api/sessions/{session_id}").json()
    assert session["status"] == "stopped" and session["alerts"] >= 5


class TestLive:
    def test_inventory_and_names_survive_a_restart(self, client, fake_card):
        fake_card.append(arp_frame(time.time(), ROUTER, "10.0.0.1"))
        client.post("/api/sessions", json=LIVE)
        state = wait_for(client, lambda s: s.get("devices"))
        assert state["devices"][0]["role"] == "gateway" and state["alerts"] == []
        assert client.put(f"/api/devices/{ROUTER}", json={"label": " My router "}).is_success
        assert client.delete("/api/devices").status_code == 409  # in use

        # Second session: the router is known, so only the guest is new.
        fake_card.append(arp_frame(time.time(), GUEST, "10.0.0.66"))
        client.post("/api/sessions", json=LIVE)
        state = wait_for(client, lambda s: len(s.get("devices", [])) == 2)
        assert state["devices"][0]["label"] == "My router"
        assert [a["title"] for a in state["alerts"]] == [
            "New device joined: Private (randomised) address"
        ]
        client.post("/api/sessions/current/stop")
        assert client.delete("/api/devices").json() == {"forgotten": 2}

    def test_failure_is_reported_and_stored(self, client, fake_card, monkeypatch):
        def broken(*_):
            raise live.CaptureError("No permission.")
            yield

        monkeypatch.setattr(live, "capture", broken)
        session_id = client.post("/api/sessions", json=LIVE).json()["session_id"]
        assert wait_for(client, lambda s: s["status"] == "error")["error"] == "No permission."
        client.post("/api/sessions/current/stop")
        assert client.get(f"/api/sessions/{session_id}").json()["error"] == "No permission."

    def test_unknown_interface(self, client, fake_card):
        body = {"mode": "live", "interface": "nope"}
        assert client.post("/api/sessions", json=body).status_code == 409


class TestDiscovery:
    @pytest.fixture(autouse=True)
    def network(self, monkeypatch):
        target = discovery.target_for("10.0.0.5", "", "255.255.255.0")
        monkeypatch.setattr(discovery, "current_target", lambda ip="": target)
        monkeypatch.setattr(discovery, "scan", lambda _: [("10.0.0.1", ROUTER)])

    def test_works_without_capture(self, client):
        assert client.get("/api/discovery").json() == {"network": "10.0.0.0/24"}
        result = client.post("/api/discovery").json()
        assert (result["network"], result["found"]) == ("10.0.0.0/24", 1)
        devices = client.get(f"/api/sessions/{result['session_id']}/devices").json()
        assert devices[0]["ips"] == ["10.0.0.1"]

    def test_scans_the_chosen_adapter_only(self, client, fake_card, monkeypatch):
        asked = []
        target = discovery.target_for("10.0.0.5", "", "255.255.255.0")
        monkeypatch.setattr(discovery, "current_target", lambda ip="": asked.append(ip) or target)
        assert client.get("/api/discovery", params={"interface": "card0"}).is_success
        assert client.post("/api/discovery", json={"interface": "card0"}).is_success
        assert asked == ["10.0.0.5", "10.0.0.5"]
        assert client.post("/api/discovery", json={"interface": "other"}).status_code == 409
        assert client.post("/api/discovery", json={"network": "8.8.8.0/24"}).status_code == 422

    def test_real_devices_never_mix_with_demo(self, client):
        client.post("/api/sessions", json={"mode": "demo"})
        client.post("/api/discovery")
        state = client.get("/api/state").json()
        assert state["mode"] == "discovery" and len(state["devices"]) == 1
        # The new scan already knew this device, but none of the demo ones.
        assert client.delete("/api/devices").status_code == 409


def test_reviewing_alerts_now_and_later(client, fake_card):
    now = time.time()
    fake_card += [arp_frame(now, ROUTER, "10.0.0.1"), arp_frame(now + 1, GUEST, "10.0.0.1")]
    session_id = client.post("/api/sessions", json=LIVE).json()["session_id"]
    alert = wait_for(client, lambda s: s.get("alerts"))["alerts"][0]
    assert alert["severity"] == "critical"
    url = f"/api/sessions/{session_id}/alerts"
    assert client.put(f"{url}/{alert['number']}", json={"reviewed": True}).status_code == 204
    assert client.get("/api/state").json()["alerts"][0]["reviewed"] is True
    client.post("/api/sessions/current/stop")
    client.post("/api/sessions", json={"mode": "demo"})  # now it only lives in the database
    assert client.get(url).json()[0]["reviewed"] is True
    client.put(f"{url}/{alert['number']}", json={"reviewed": False})
    assert client.get(url).json()[0]["reviewed"] is False
    assert client.put(f"{url}/999", json={"reviewed": True}).status_code == 404


def test_privacy_mask_covers_every_reading_endpoint(client, imported):
    base = f"/api/sessions/{imported}"
    for path in ("/api/state", "/api/sessions", base, *(f"{base}/{part}" for part in
                 ("connections", "dns", "devices", "alerts"))):  # fmt: skip
        open_text = client.get(path).text
        masked = client.get(path, params={"privacy": True}).text
        assert open_text != masked
        for secret in ("10.20.30.", "a0:40:a0", ".example", "family-nas", "home.pcap"):
            assert secret not in masked, f"{secret} in {path}"


def test_deleting_sessions(client, imported):
    assert client.delete(f"/api/sessions/{imported}").status_code == 204
    assert client.get(f"/api/sessions/{imported}/connections").status_code == 404
    assert client.get("/api/state").json()["mode"] == "idle"
