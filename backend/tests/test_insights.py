"""TLS greetings, names, learned behaviour, own rules, mutes, health, map, export."""

import csv
import io
import json
import struct
import time
from datetime import datetime
from itertools import pairwise

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

from conftest import wait_for
from helpers import ATTACKER, INTERNET, LAPTOP, LAPTOP_MAC, ROUTER, ROUTER_MAC, data, dns, run, syn
from netscope import geo
from netscope.activity import STEP, learn
from netscope.analyzer import Analyzer
from netscope.config import Thresholds
from netscope.decoder import decode
from netscope.detectors import BehaviourDetector, Rule, RuleDetector
from netscope.health import assess
from netscope.models import Packet, RawFrame
from netscope.sources.demo import THERMOSTAT, client_hello, server_hello
from netscope.tls import HelloReader, parse_hello


def frame(packet, ts=1.0):
    raw = bytes(packet)
    return RawFrame(ts, raw, len(raw))


def tls_packet(payload, *, back=False, ts=1.0):
    there = IP(src=LAPTOP, dst=INTERNET) / TCP(sport=50000, dport=443, flags="PA")
    answer = IP(src=INTERNET, dst=LAPTOP) / TCP(sport=443, dport=50000, flags="PA")
    macs = (ROUTER_MAC, LAPTOP_MAC) if back else (LAPTOP_MAC, ROUTER_MAC)
    return frame(Ether(src=macs[0], dst=macs[1]) / (answer if back else there) / payload, ts)


class TestTls:
    def test_name_and_version_are_read(self):
        analyzer = Analyzer()
        analyzer.feed(tls_packet(client_hello("shop.example")))
        analyzer.feed(tls_packet(server_hello(0x0304), back=True, ts=2.0))
        connections, _, (record,) = analyzer.flows.drain()
        assert (record.name, record.version, record.connections) == ("shop.example", 0x0304, 1)
        assert (record.client_ip, record.server_ip) == (LAPTOP, INTERNET)
        assert connections[0].server_name == "shop.example"

    def test_old_versions_are_told_apart(self):
        assert parse_hello(server_hello(0x0301)[5:]).version == 0x0301
        assert parse_hello(server_hello(0x0303)[5:]).version == 0x0303

    def test_a_greeting_in_two_packets_is_joined(self):
        reader, hello = HelloReader(), client_hello("a-long-name.example")
        first = decode(tls_packet(hello[:40]))
        second = decode(tls_packet(hello[40:]))
        assert reader.read(first) is None
        assert reader.read(second).name == "a-long-name.example"

    @pytest.mark.parametrize("cut", range(1, 90, 4))
    def test_damaged_greetings_never_raise(self, cut):
        for hello in (client_hello("x.example"), server_hello(0x0304)):
            parse_hello(hello[5 : 5 + cut])
            parse_hello(hello[5:20] + b"\xff" * cut)

    def test_strange_names_are_dropped(self):
        assert parse_hello(client_hello("<script>.example")[5:]).name == ""

    def test_payload_does_not_survive_the_analysis(self):
        packet = decode(tls_packet(b"secret password"))
        assert packet.payload is not None
        Analyzer().process(packet)
        assert packet.payload is None

    def test_encrypted_dns_is_recognised_by_address_and_name(self):
        analyzer = Analyzer()
        analyzer.process(syn(1, src=LAPTOP, dst="9.9.9.9", port=443))
        analyzer.feed(tls_packet(client_hello("cloudflare-dns.com")))
        connections, *_ = analyzer.flows.drain()
        assert {c.service for c in connections} == {"DNS over HTTPS"}


class TestNames:
    def test_an_answer_names_the_connection(self):
        analyzer = Analyzer()
        reply = DNS(
            qr=1,
            qd=DNSQR(qname="cdn.example"),
            an=[
                DNSRR(rrname="cdn.example", type="CNAME", rdata="edge.example"),
                DNSRR(rrname="edge.example", rdata=INTERNET),
            ],
        )
        analyzer.feed(
            frame(
                Ether(src=ROUTER_MAC, dst=LAPTOP_MAC)
                / IP(src=ROUTER, dst=LAPTOP)
                / UDP(sport=53, dport=5000)
                / reply
            )
        )
        analyzer.process(syn(2, src=LAPTOP, dst=INTERNET, port=443))
        connections, *_ = analyzer.flows.drain()
        assert next(c for c in connections if c.server_port == 443).server_name == "cdn.example"

    @pytest.mark.parametrize(
        ("announced", "expected"),
        [
            ("living-room-tv.local", "living-room-tv"),
            ("0a1b2c3d-1111-2222-3333-444455556666.local", ""),  # random on purpose
            ("_airplay._tcp.local", ""),
        ],
    )
    def test_mdns_names_a_device(self, announced, expected):
        message = DNS(id=0, qr=1, aa=1, qd=[], an=[DNSRR(rrname=announced, rdata=LAPTOP)])
        packet = decode(
            frame(
                Ether(src=LAPTOP_MAC, dst="01:00:5e:00:00:fb")
                / IP(src=LAPTOP, dst="224.0.0.251")
                / UDP(sport=5353, dport=5353)
                / message
            )
        )
        assert packet.device_name == expected


# A Monday at noon, local time, far enough from any change to daylight saving time.
NOON = datetime(2026, 1, 12, 12).timestamp()


def history(days=14, amount=1_000_000, hours=range(8, 20), services=("HTTPS",), watched=True):
    rows = [
        {
            "mac": LAPTOP_MAC,
            "start": int(NOON - 43_200 - day * 86_400 + hour * 3600),
            "bytes": amount,
        }
        for day in range(1, days + 1)
        for hour in hours
    ]
    if watched:  # another device that never sleeps shows that NetScope was running
        rows += [{**row, "mac": ROUTER_MAC, "start": row["start"] + h * 3600}
                 for row in rows[:: len(hours)] for h in range(-8, 16)]  # fmt: skip
    return learn(rows, [{"mac": LAPTOP_MAC, "service": s} for s in services])


def behaviour(baselines):
    return BehaviourDetector(Thresholds(), baselines, lambda mac: "laptop", ROUTER_MAC.__eq__)


class TestBehaviour:
    def test_nothing_is_reported_before_enough_was_learned(self):
        short = history(days=2)
        assert not short[LAPTOP_MAC].ready
        assert run(behaviour(short), [data(NOON, 900e6)]) == []

    def test_far_more_data_than_usual_is_reported_once_per_step(self):
        detector = behaviour(history())
        assert run(detector, [data(NOON + i, 10e6) for i in range(5)]) == []
        (alert,) = run(detector, [data(NOON + 5 + i, 10e6) for i in range(5)])
        assert "more data than usual" in alert.title and alert.key.endswith(":volume")

    def test_a_busy_device_gets_a_higher_limit(self):
        assert run(behaviour(history(amount=100_000_000)), [data(NOON, 390e6)]) == []

    def test_a_new_service_of_a_simple_device(self):
        detector = behaviour(history())
        packets = [syn(NOON + i, src=LAPTOP, dst=INTERNET, port=22) for i in range(3)]
        for packet in packets:
            packet.src_mac = LAPTOP_MAC
        (alert,) = run(detector, packets)
        assert alert.title == "laptop does something new: SSH"

    def test_usual_services_and_answers_are_fine(self):
        detector = behaviour(history(services=("SSH",)))
        packet = syn(NOON, src=LAPTOP, dst=INTERNET, port=22)
        reply = syn(NOON, src=LAPTOP, dst=ATTACKER, port=50_000, ack=True)
        packet.src_mac = reply.src_mac = LAPTOP_MAC
        assert run(detector, [packet, reply]) == []

    def test_devices_with_many_tasks_may_try_new_ones(self):
        packet = syn(NOON, src=LAPTOP, dst=INTERNET, port=22)
        packet.src_mac = LAPTOP_MAC
        many = history(services=[f"port {n}/tcp" for n in range(20)])
        assert run(behaviour(many), [packet]) == []

    def test_an_unusual_hour(self):
        night = NOON - 9 * 3600  # three o'clock
        (alert,) = run(behaviour(history()), [data(night, 2e6), data(night + 1, 2e6)])
        assert "unusual hour" in alert.title
        assert run(behaviour(history()), [data(NOON, 2e6)]) == []

    def test_an_hour_nobody_watched_proves_nothing(self):
        assert run(behaviour(history(watched=False)), [data(NOON - 9 * 3600, 2e6)]) == []

    def test_learning_merges_sessions(self):
        rows = [{"mac": "a", "start": STEP, "bytes": 1}, {"mac": "a", "start": STEP, "bytes": 2}]
        assert learn(rows, [])["a"].typical == 3


def rules(*wanted):
    return RuleDetector(wanted, lambda mac: "laptop")


class TestRules:
    @pytest.mark.parametrize(
        ("kind", "value", "packet", "matches"),
        [
            ("contact", "203.0.113.0/24", syn(NOON, dst=INTERNET), True),
            ("contact", INTERNET, data(NOON, 100), True),
            ("contact", "198.51.100.1", syn(NOON, dst=INTERNET), False),
            ("domain", "bad.example", dns(NOON, "x.bad.example"), True),
            ("domain", "bad.example", dns(NOON, "notbad.example"), False),
            ("domain", "bad.example", dns(NOON, "bad.example", response=True), False),
            ("port", "23", syn(NOON, port=23), True),
            ("port", "23/udp", syn(NOON, port=23), False),
        ],
    )
    def test_kinds(self, kind, value, packet, matches):
        assert bool(run(rules(Rule(1, "Mine", kind, value)), [packet])) is matches

    def test_volume_counts_one_hour(self):
        detector = rules(Rule(1, "Mine", "volume", "10", device=LAPTOP_MAC))
        assert run(detector, [data(NOON, 6e6), data(NOON + 3700, 6e6)]) == []
        (alert,) = run(detector, [data(NOON + 3800, 6e6)])
        assert "12 MB" in alert.summary

    def test_only_the_chosen_device_and_hours(self):
        other = Rule(1, "Mine", "contact", INTERNET, device="02:00:00:00:00:99")
        assert run(rules(other), [data(NOON, 1)]) == []
        night = Rule(1, "Mine", "contact", INTERNET, from_hour=22, to_hour=6)
        assert run(rules(night), [data(NOON, 1)]) == []
        assert len(run(rules(night), [data(NOON - 9 * 3600, 1)])) == 1

    def test_a_flood_of_matches_stays_cheap(self):
        flood = [data(NOON + i / 1000, 1) for i in range(500)]
        assert len(run(rules(Rule(1, "Mine", "contact", INTERNET)), flood)) == 1

    @pytest.mark.parametrize(
        "body",
        [
            {"kind": "contact", "value": "not an address"},
            {"kind": "domain", "value": "exa mple"},
            {"kind": "port", "value": "70000"},
            {"kind": "volume", "value": "nan"},
            {"kind": "volume", "value": "-1"},
            {"kind": "port", "value": "22", "from_hour": 3},
            {"kind": "port", "value": "22", "device": "everything"},
            {"kind": "script", "value": "x"},
        ],
    )
    def test_wrong_rules_are_refused(self, client, body):
        assert client.post("/api/rules", json={"name": "x", **body}).status_code == 422

    def test_life_of_a_rule(self, client):
        body = {"name": "Old phone line", "kind": "port", "value": "23/TCP", "severity": "high"}
        number = client.post("/api/rules", json=body).json()["id"]
        (stored,) = client.get("/api/rules").json()
        assert (stored["value"], stored["enabled"]) == ("23/tcp", True)
        changed = {**body, "enabled": False}
        assert client.put(f"/api/rules/{number}", json=changed).status_code == 204
        assert client.get("/api/rules").json()[0]["enabled"] is False
        assert client.delete(f"/api/rules/{number}").status_code == 204
        assert client.put(f"/api/rules/{number}", json=body).status_code == 404
        # Its alerts and mutes must not pass to the next rule.
        assert client.post("/api/rules", json=body).json()["id"] > number

    def test_a_new_rule_works_in_the_running_session(self, client):
        client.post("/api/sessions", json={"mode": "demo"})
        wait_for(client, lambda s: s.get("packets", 0) > 1000)
        body = {"name": "Video", "kind": "contact", "value": "203.0.113.20"}
        client.post("/api/rules", json=body)
        state = wait_for(client, lambda s: any(a["title"] == "Video" for a in s["alerts"]))
        assert next(a for a in state["alerts"] if a["title"] == "Video")["kind"] == "rule"


@pytest.fixture
def demo(client):
    """A finished ten-minute demo story."""
    number = client.post("/api/sessions", json={"mode": "demo"}).json()["session_id"]
    wait_for(client, lambda s: len(s.get("alerts", [])) >= 6)
    client.post("/api/sessions/current/stop")
    return number


def by_kind(client, number, kind):
    alerts = client.get(f"/api/sessions/{number}/alerts").json()
    return next(a for a in alerts if a["kind"] == kind)


class TestMutes:
    def test_false_alarm_and_back(self, client, demo):
        alert = by_kind(client, demo, "port_scan")
        url = f"/api/sessions/{demo}/alerts/{alert['number']}"
        before = client.get("/api/state").json()["health"]["score"]
        assert client.put(url, json={"false_alarm": True}).status_code == 204
        changed = by_kind(client, demo, "port_scan")
        assert (changed["verdict"], changed["reviewed"], changed["muted"]) == (
            "false_alarm", True, True,
        )  # fmt: skip
        assert client.get("/api/state").json()["health"]["score"] > before
        assert [m["title"] for m in client.get("/api/mutes").json()] == [alert["title"]]
        client.put(url, json={"false_alarm": False})
        assert by_kind(client, demo, "port_scan") == alert
        assert client.get("/api/mutes").json() == []

    def test_a_muted_kind_stays_quiet_in_the_next_session(self, client, demo):
        alert = by_kind(client, demo, "arp_spoof")
        url = f"/api/sessions/{demo}/alerts/{alert['number']}/mute"
        assert client.post(url, json={"scope": "kind", "hours": 1}).status_code == 204
        client.post("/api/sessions", json={"mode": "demo"})
        state = wait_for(client, lambda s: len(s.get("alerts", [])) >= 6)
        assert {a["kind"] for a in state["alerts"] if a["muted"]} == {"arp_spoof"}
        (mute,) = client.get("/api/mutes").json()
        assert mute["demo"] and mute["key"] == "kind:arp_spoof"
        assert client.delete(f"/api/mutes/{mute['id']}").status_code == 204
        assert not any(a["muted"] for a in client.get("/api/state").json()["alerts"])

    def test_demo_mutes_never_hide_real_alerts(self, repository):
        repository.add_mute("kind:arp_spoof", True, "Demo", None)
        assert repository.mutes_for(False) == {}
        assert repository.mutes_for(True) == {"kind:arp_spoof": None}

    def test_mutes_run_out(self, repository):
        repository.add_mute("key", False, "Title", time.time() - 1)
        assert repository.mutes() == []

    def test_unknown_alert(self, client, demo):
        body = {"scope": "this", "hours": None}
        assert client.post(f"/api/sessions/{demo}/alerts/999/mute", json=body).status_code == 404


def health(**changes):
    values = {
        "packets": 1, "alerts": [], "devices": [], "services": {}, "tls_versions": {},
        "dns_queries": 0, "dns_failures": 0,
    }  # fmt: skip
    return assess(**(values | changes))


def an_alert(severity, **state):
    return {"severity": severity, "title": "Scan", "reviewed": False, "muted": False, **state}


class TestHealth:
    def test_no_traffic_no_score(self):
        assert health(packets=0) is None

    def test_a_quiet_network_is_good(self):
        assert (health()["score"], health()["level"]) == (100, "good")

    def test_the_reasons_explain_every_missing_point(self):
        result = health(
            alerts=[an_alert("critical"), an_alert("medium"), an_alert("info")],
            services={"Telnet": 1, "HTTP": 1},
            tls_versions={0x0301: 2, 0x0304: 9},
            dns_queries=100,
            dns_failures=50,
        )
        assert result["score"] == 100 - sum(item["points"] for item in result["lost"])
        assert len(result["lost"]) == 6 and result["level"] == "risk"

    def test_many_small_alerts_never_outweigh_a_critical_one(self):
        many = health(alerts=[an_alert("medium")] * 40)
        assert many["score"] > health(alerts=[an_alert("critical")])["score"]

    def test_handled_alerts_do_not_count(self):
        handled = [an_alert("critical", reviewed=True), an_alert("high", muted=True)]
        assert health(alerts=handled)["score"] == 100

    def test_strangers_count_only_once_the_trusted_list_is_used(self):
        stranger = {"trusted": False, "label": "", "role": ""}
        assert health(devices=[stranger])["score"] == 100
        assert health(devices=[stranger, {**stranger, "trusted": True}])["score"] == 97


class TestServicesInUse:
    def test_knocking_on_a_port_is_not_using_it(self):
        analyzer = Analyzer()
        analyzer.process(syn(1, port=23))
        analyzer.process(syn(2, port=80))
        request = syn(3, port=80)
        request.syn, request.payload = False, memoryview(b"GET")
        analyzer.process(request)
        assert set(analyzer.stats.in_use) == {"HTTP"}
        connections, *_ = analyzer.flows.drain()
        assert {c.service: c.has_content for c in connections} == {"Telnet": False, "HTTP": True}


class TestInsights:
    def test_the_demo_shows_learned_behaviour(self, client, demo):
        alert = by_kind(client, demo, "behaviour")
        assert "SSH" in alert["title"] and "hallway-thermostat" in alert["title"]
        profile = client.get(f"/api/sessions/{demo}/devices/{THERMOSTAT.mac}").json()
        assert profile["history"] == "invented" and profile["baseline"]["ready"]
        assert "SSH" in {s["service"] for s in profile["services"]}
        assert "SSH" not in profile["baseline"]["services"]
        assert profile["activity"] and profile["hours"] and profile["lookups"]

    def test_stored_health_matches_the_live_one(self, client, demo):
        stored = client.get(f"/api/sessions/{demo}/health").json()
        assert stored == client.get("/api/state").json()["health"]

    def test_encryption(self, client, demo):
        facts = client.get(f"/api/sessions/{demo}/encryption").json()
        versions = {v["version"]: v for v in facts["tls"]["versions"]}
        assert versions["TLS 1.0"]["outdated"] and not versions["TLS 1.3"]["outdated"]
        assert [r["service"] for r in facts["readable"]] == ["HTTP"]
        assert facts["dns"]["encrypted"][0]["service"] == "DNS over TLS"
        page = client.get(f"/api/sessions/{demo}/tls?sort=oldest").json()
        assert page["items"][0]["name"] == "updates.nasvendor.example"

    def test_destinations_add_up(self, client, demo):
        found = client.get(f"/api/sessions/{demo}/destinations").json()
        assert found["invented"] and found["unknown"]["hosts"] == 0
        sizes = [p["bytes_sent"] + p["bytes_received"] for p in found["places"]]
        assert sizes == sorted(sizes, reverse=True) and all(sizes)

    def test_comparison(self, client, demo):
        same = client.get(f"/api/comparison?before={demo}&after={demo}").json()
        assert same["devices"]["new_count"] == same["names"]["gone_count"] == 0
        assert client.get(f"/api/comparison?before={demo}&after=999").status_code == 404

    def test_trusting_a_device(self, client, fake_card):
        from conftest import arp_frame

        fake_card.append(arp_frame(time.time(), LAPTOP_MAC, LAPTOP))
        client.post("/api/sessions", json={"mode": "live", "interface": "card0"})
        wait_for(client, lambda s: s.get("devices"))
        url = f"/api/devices/{LAPTOP_MAC}"
        assert client.put(url, json={"trusted": True}).status_code == 204
        assert client.put(url, json={"label": "Mine"}).status_code == 204
        client.post("/api/sessions", json={"mode": "live", "interface": "card0"})
        (device,) = wait_for(client, lambda s: s.get("devices"))["devices"]
        assert device["trusted"] and device["label"] == "Mine"


class TestGeo:
    def test_known_and_unknown_addresses(self):
        assert geo.country_of("8.8.8.8") == "US"
        assert geo.country_of("193.0.6.139") == "NL"
        assert geo.country_of("2001:67c:2e8:22::c100:68b") == "NL"
        for ip in ("10.0.0.1", "203.0.113.5", "240.0.0.1", "0.0.0.0", "::1", "rubbish"):
            assert geo.country_of(ip) == "", ip

    def test_every_block_is_in_order_and_has_a_country(self):
        codes, tables = geo._tables()
        for starts, countries in tables:
            assert len(starts) == len(countries) > 100_000
            assert all(a < b for a, b in pairwise(starts))
            assert max(countries) * 2 < len(codes)


class TestExport:
    @pytest.mark.parametrize("what", ["connections", "dns", "tls", "devices", "alerts"])
    def test_csv(self, client, demo, what):
        answer = client.get(f"/api/sessions/{demo}/export/{what}.csv")
        assert "attachment" in answer.headers["content-disposition"]
        rows = list(csv.DictReader(io.StringIO(answer.text.removeprefix("\ufeff"))))
        assert rows and None not in rows[0]

    def test_formulas_from_the_network_are_defused(self):
        from netscope.exports import csv_lines

        row = {"client_ip": LAPTOP, "name": "=cmd|' /C calc'!A0", "type": "A", "queries": -1,
               "answers": 0, "failures": 0, "first_seen": 1, "last_seen": 1}  # fmt: skip
        text = "".join(csv_lines([row], "dns", lambda r: r))
        assert "'=cmd" in text and ",-1," in text

    def test_json_is_complete(self, client, demo):
        whole = json.loads(client.get(f"/api/sessions/{demo}/export.json").text)
        assert len(whole["connections"]) == whole["session"]["connections"]
        assert whole["health"]["score"] <= 100 and "id" not in whole["devices"][0]

    def test_report(self, client, demo):
        pypdf = pytest.importorskip("pypdf")
        answer = client.get(f"/api/sessions/{demo}/report.pdf")
        assert answer.content.startswith(b"%PDF")
        pages = pypdf.PdfReader(io.BytesIO(answer.content)).pages
        text = "\n".join(page.extract_text() for page in pages)
        for expected in ("Network report", "Health score", "hallway-thermostat", "TLS 1.0"):
            assert expected in text, expected

    def test_text_from_the_network_cannot_become_markup(self, client, demo):
        from netscope import report

        nasty = '<img src="http://203.0.113.5/x"/> & <b>bold</b> \u202e\u4e2d'
        session = client.get(f"/api/sessions/{demo}").json() | {"mode": "pcap", "source": nasty}
        empty = {"tls": {"versions": []}, "readable": []}
        assert report.build(
            {"session": session, "health": None, "alerts": [], "devices": [],
             "services": {nasty: 5}, "places": {"places": [], "invented": False},
             "encryption": empty}
        ).startswith(b"%PDF")  # fmt: skip

    def test_masked_exports_hold_no_real_names(self, client, demo):
        import pypdf

        real = {d["hostname"] for d in client.get(f"/api/sessions/{demo}/devices").json()}
        urls = [f"export/{w}.csv" for w in ("connections", "dns", "tls", "devices", "alerts")]
        for url in [*urls, "export.json", "report.pdf"]:
            answer = client.get(f"/api/sessions/{demo}/{url}?privacy=true")
            text = answer.text
            if url.endswith("pdf"):
                pages = pypdf.PdfReader(io.BytesIO(answer.content)).pages
                text = "\n".join(page.extract_text() for page in pages)
            assert "10.20.30." not in text and ".example" not in text, url
            assert not [name for name in real - {""} if name in text], url


def test_masked_alerts_do_not_name_devices(client, demo):
    """Behaviour alerts mention the device by name in the middle of a sentence."""
    text = client.get(f"/api/sessions/{demo}/alerts?privacy=true").text
    assert "hallway" not in text and "SSH" in text
    assert "hallway" not in client.get("/api/state?privacy=true").text


def test_hello_helper_builds_what_scapy_also_understands():
    hello = client_hello("a.example")
    assert struct.unpack_from("!H", hello, 3)[0] == len(hello) - 5
    assert isinstance(decode(tls_packet(hello)), Packet)
