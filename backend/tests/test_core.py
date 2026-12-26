"""Statistics, device inventory, alert merging and capture files."""

import ipaddress
import itertools

import pytest

from helpers import (
    ATTACKER_MAC,
    INTERNET,
    LAPTOP,
    LAPTOP_MAC,
    ROUTER,
    ROUTER_MAC,
    arp,
    data,
    dns,
    syn,
)  # fmt: skip
from netscope.analyzer import AlertBook, Analyzer
from netscope.models import Alert, Packet, RawFrame, Severity
from netscope.netutil import format_rate, is_group_address, is_local, vendor_of
from netscope.sources.pcap import PcapError, read_pcap, write_pcap
from netscope.stats import BoundedCounter, TimeSeries, TrafficStats, direction_of, service_of


class TestStats:
    def test_direction(self):
        assert direction_of(data(0, 1)) == "download"
        assert direction_of(data(0, 1, src=LAPTOP, dst=INTERNET)) == "upload"
        assert direction_of(data(0, 1, src=LAPTOP, dst=ROUTER)) == "local"
        assert direction_of(arp(0, ROUTER, ROUTER_MAC)) == "local"

    def test_public_ipv6_direction_uses_the_gateway(self):
        p = data(0, 1, src="2001:db8:1::5", dst="2001:db8:2::9")
        assert direction_of(p, gateway_mac=ROUTER_MAC) == "download"
        p.src_mac = LAPTOP_MAC
        assert direction_of(p, gateway_mac=ROUTER_MAC) == "upload"

    def test_service_names(self):
        assert service_of(data(0, 1)) == "HTTPS"
        assert service_of(Packet(0, 1, transport="udp", src_port=443, dst_port=9)) == "QUIC"
        assert service_of(Packet(0, 1, transport="tcp", src_port=5, dst_port=9)) == "Other TCP"

    def test_series_includes_idle_gaps_and_keeps_totals(self):
        s = TimeSeries()
        s.add(10, "download", 100)
        s.add(14, "download", 300)
        out = s.series(10, 14)
        assert out["download"] == [100, 0, 0, 0, 300]

    def test_incomplete_last_step_is_left_out_while_growing(self):
        s = TimeSeries()
        for i in range(995):
            s.add(i, "download", 100)
        assert s.series(0, 994, growing=True)["download"][-1] == 100
        assert s.series(0, 994)["download"][-1] < 100

    def test_long_capture_is_merged_without_losing_bytes(self):
        s = TimeSeries(max_buckets=100, keep_all=True)
        for i in range(5000):
            s.add(i, "upload", 10)
        out = s.series(0, 4999)
        assert len(out["times"]) <= 151
        assert sum(out["upload"]) * out["step"] == 50_000

    def test_live_session_drops_old_seconds(self):
        s = TimeSeries(max_buckets=100)
        for i in range(5000):
            s.add(i, "local", 1)
        assert len(s._buckets) <= 100
        assert sum(s.series(4990, 4999)["local"]) == 10

    def test_counter_is_bounded_and_keeps_the_largest(self):
        c = BoundedCounter(limit=10)
        c.add("big", 1000)
        for i in range(500):
            c.add(str(i))
        assert len(c.counts) <= 10 and c.top(1) == [("big", 1000)]

    def test_dns_answers_are_matched_to_queries(self):
        s = TrafficStats()
        s.add(dns(0, "ok.example"))
        s.add(dns(0.1, "bad.example"))
        s.add(dns(0.2, "bad.example", response=True, rcode=3))
        assert (s.dns_queries, s.dns_responses, s.dns_failures) == (2, 1, 1)
        assert {e["name"]: e["status"] for e in s.recent_dns} == {
            "ok.example": "pending",
            "bad.example": "not found",
        }


class TestAnalyzer:
    def test_gateway_is_recognised(self):
        a = Analyzer()
        a.process(arp(0, ROUTER, ROUTER_MAC))
        a.process(data(1, 100))
        assert a.devices.devices[ROUTER_MAC].role == "gateway"
        assert a.devices.is_gateway(ROUTER)
        assert INTERNET not in a.devices.devices[ROUTER_MAC].ips

    def test_repeats_merge_and_resume_later_as_new_alert(self):
        a = Analyzer()
        for i in range(60):
            a.process(syn(i * 0.1, port=i + 1))
        assert [x.kind for x in a.alerts.alerts] == ["port_scan"]
        assert a.alerts.alerts[0].evidence[0].observed == "60"
        for i in range(60):
            a.process(syn(1000 + i * 0.1, port=i + 1))
        assert len(a.alerts.alerts) == 2

    def test_scanned_neighbours_are_inventoried_and_alerted(self):
        a = Analyzer(known_macs=[ROUTER_MAC])
        a.add_neighbour(ROUTER, ROUTER_MAC, 0)
        a.add_neighbour("192.168.1.66", ATTACKER_MAC, 0)
        assert len(a.devices.devices) == 2
        assert [x.kind for x in a.alerts.alerts] == ["new_device"]

    def test_garbage_frames_are_counted(self):
        a = Analyzer()
        a.feed(RawFrame(0, b"\x01", 1))
        assert a.undecodable == 1


class TestPcap:
    def test_round_trip(self, tmp_path):
        frames = [RawFrame(1000.25, bytes(60), 1514), RawFrame(1001.5, b"\x01" * 20, 20)]
        path = tmp_path / "x.pcap"
        assert write_pcap(path, frames) == 2
        assert list(read_pcap(path)) == frames

    def test_pcapng(self, tmp_path):
        from scapy.utils import wrpcapng

        path = tmp_path / "x.pcapng"
        from scapy.layers.l2 import ARP, Ether

        packet = Ether(src=LAPTOP_MAC) / ARP()
        packet.time = 1234.5
        wrpcapng(str(path), [packet])
        (frame,) = read_pcap(path)
        assert frame.ts == pytest.approx(1234.5) and frame.linktype == 1

    def test_not_a_capture(self, tmp_path):
        path = tmp_path / "x.pcap"
        path.write_text("hello world")
        with pytest.raises(PcapError, match="not a PCAP"):
            list(read_pcap(path))

    def test_cut_off_file_keeps_readable_packets(self, tmp_path):
        path = tmp_path / "x.pcap"
        write_pcap(path, [RawFrame(i, bytes(60), 60) for i in range(5)])
        path.write_bytes(path.read_bytes()[:-70])
        assert len(list(read_pcap(path))) in (3, 4)

    def test_header_only_and_truncated_header(self, tmp_path):
        path = tmp_path / "x.pcap"
        write_pcap(path, [])
        assert list(read_pcap(path)) == []
        path.write_bytes(path.read_bytes()[:10])
        with pytest.raises(PcapError):
            list(read_pcap(path))


def test_a_flood_of_harmless_alerts_cannot_hide_a_serious_one():
    book = AlertBook(300, limit=5)

    def add(key, severity):
        book.add(Alert("kind", key, severity, key, "", 1000.0, [], "", [], []))

    add("spoofing", Severity.CRITICAL)
    add("scan", Severity.HIGH)
    for number in range(50):
        add(f"device {number}", Severity.INFO)
    assert [a.key for a in book.alerts] == [
        "spoofing", "scan", "device 47", "device 48", "device 49",
    ]  # fmt: skip


def test_the_fast_address_checks_agree_with_python():
    """They run for every packet, so IPv4 is judged without `ipaddress`."""
    local = [ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
    )]  # fmt: skip
    edges = (0, 1, 9, 10, 15, 16, 31, 32, 127, 168, 169, 172, 192, 223, 224, 239, 240, 254, 255)
    for first, second, last in itertools.product(edges, edges, (0, 1, 255)):
        ip = f"{first}.{second}.0.{last}"
        address = ipaddress.ip_address(ip)
        inside = any(address in network for network in local)
        assert is_local(ip) == inside, ip
        everyone = ip == "255.255.255.255" or (inside and last == 255)
        special = address.is_multicast or address.is_unspecified
        assert is_group_address(ip) == (special or everyone), ip
    for text in ("", "x", "1.2.3", "a.b.c.d", "::ffff:10.0.0.1"):
        assert not is_local(text)


def test_address_helpers():
    assert is_local("192.168.1.1") and is_local("fe80::1") and not is_local("203.0.113.1")
    assert is_group_address("224.0.0.1") and is_group_address("192.168.1.255")
    assert vendor_of("b8:27:eb:00:00:01").startswith("Raspberry Pi")
    assert vendor_of("02:00:00:00:00:01").startswith("Private")
    assert format_rate(1_250_000) == "10 Mbit/s"
