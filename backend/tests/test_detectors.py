"""Each rule is tested on both sides: it fires on the attack, and stays quiet on
similar-looking normal traffic."""

import hashlib

import pytest

from helpers import (
    ATTACKER,
    ATTACKER_MAC,
    INTERNET,
    LAPTOP,
    LAPTOP_MAC,
    ROUTER,
    ROUTER_MAC,
    arp,
    data,
    dns,
    run,
    syn,
)  # fmt: skip
from netscope.config import Thresholds
from netscope.detectors import (
    ArpSpoofDetector,
    NewDeviceDetector,
    PortScanDetector,
    SuspiciousDnsDetector,
    TrafficSpikeDetector,
)
from netscope.detectors.suspicious_dns import entropy, registered_domain
from netscope.detectors.window import SlidingSet, WindowedGroups
from netscope.models import Severity

T = Thresholds()


class TestWindow:
    def test_old_items_expire_and_repeats_refresh(self):
        s = SlidingSet(10)
        s.add("a", 0)
        s.add("b", 5)
        s.add("a", 9)
        s.add("c", 16)
        assert s.items() == ["a", "c"]

    def test_groups_are_bounded(self):
        groups = WindowedGroups(10, max_groups=3)
        for i in range(100):
            groups.add(i, "x", i)
        assert len(groups) == 3


class TestNewDevice:
    def test_quiet_while_learning_then_alerts_once(self):
        d = NewDeviceDetector(T)
        assert run(d, [arp(0, ROUTER, ROUTER_MAC), arp(30, LAPTOP, LAPTOP_MAC)]) == []
        alerts = run(d, [arp(100, ATTACKER, ATTACKER_MAC), arp(101, ATTACKER, ATTACKER_MAC)])
        assert len(alerts) == 1
        assert ATTACKER_MAC in alerts[0].summary and ATTACKER in alerts[0].summary

    def test_saved_inventory_replaces_learning(self):
        d = NewDeviceDetector(T, known=[ROUTER_MAC])
        assert run(d, [arp(0, ROUTER, ROUTER_MAC)]) == []
        assert len(run(d, [arp(1, LAPTOP, LAPTOP_MAC)])) == 1

    def test_remote_hosts_behind_the_router_are_not_devices(self):
        d = NewDeviceDetector(T, known=["02:00:00:00:00:99"])
        assert run(d, [data(0, 100, src=INTERNET)]) == []


class TestPortScan:
    def test_vertical_scan(self):
        alerts = run(PortScanDetector(T), [syn(i * 0.1, port=i + 1) for i in range(40)])
        assert alerts[0].severity == Severity.HIGH
        assert alerts[-1].evidence[0].observed == "40"
        assert len({a.key for a in alerts}) == 1

    def test_one_below_threshold_is_quiet(self):
        ports = range(T.scan_ports - 1)
        assert run(PortScanDetector(T), [syn(i * 0.1, port=i + 1) for i in ports]) == []

    def test_a_slow_scan_is_found_once(self):
        alerts = run(PortScanDetector(T), [syn(i * 600, port=i + 1) for i in range(16)])
        assert [a.title for a in alerts] == [f"Slow port scan against {LAPTOP}"]
        assert alerts[0].severity == Severity.MEDIUM
        assert "within 2.3 hours" in alerts[0].summary

    def test_answered_ports_spread_over_time_are_quiet(self):
        packets = []
        for i in range(60):
            packets.append(syn(i * 60, port=i + 1))
            answer = syn(i * 60 + 0.01, src=LAPTOP, dst=ATTACKER, ack=True)
            answer.src_port, answer.dst_port = i + 1, 40000
            packets.append(answer)
        assert run(PortScanDetector(T), packets) == []

    def test_too_slow_or_too_few_is_quiet(self):
        assert run(PortScanDetector(T), [syn(i * 1800, port=i + 1) for i in range(40)]) == []
        assert run(PortScanDetector(T), [syn(i * 60, port=i % 14) for i in range(200)]) == []

    def test_a_fast_scan_is_not_reported_as_slow_too(self):
        packets = [syn(i * 0.1, port=i + 1) for i in range(40)] + [syn(900, port=99)]
        assert {a.key for a in run(PortScanDetector(T), packets)} == {
            f"port_scan:{ATTACKER}:{LAPTOP}"
        }

    def test_a_slow_sweep(self):
        packets = [syn(i * 300, dst=f"192.168.1.{i + 1}", port=445) for i in range(25)]
        alerts = run(PortScanDetector(T), packets)
        assert [a.title for a in alerts] == ["Slow network sweep on port 445"]

    def test_many_connections_to_one_port_are_quiet(self):
        assert run(PortScanDetector(T), [syn(i * 0.01, port=443) for i in range(500)]) == []

    def test_replies_do_not_count(self):
        packets = [syn(i * 0.1, port=i + 1, ack=True) for i in range(100)]
        assert run(PortScanDetector(T), packets) == []

    def test_horizontal_sweep_on_lan(self):
        packets = [syn(i * 0.1, dst=f"192.168.1.{i + 100}", port=445) for i in range(25)]
        alerts = run(PortScanDetector(T), packets)
        assert "sweep on port 445" in alerts[0].title

    def test_browsing_many_websites_is_quiet(self):
        packets = [syn(i * 0.1, dst=f"203.0.113.{i + 1}", port=443) for i in range(100)]
        assert run(PortScanDetector(T), packets) == []


def traffic(rates, start=0.0):
    """One second of traffic per entry, in bytes/s."""
    return [data(start + i + j / 4, r // 4) for i, r in enumerate(rates) for j in range(4)]


class TestTrafficSpike:
    def test_sustained_spike(self):
        alerts = run(TrafficSpikeDetector(T), traffic([200_000] * 90 + [5_000_000] * 20))
        assert alerts and alerts[0].severity == Severity.MEDIUM
        assert "25 times" in alerts[0].summary
        assert INTERNET in alerts[0].evidence[-1].observed

    def test_steady_and_gently_varying_traffic_is_quiet(self):
        rates = [2_000_000 + (i * 7919 % 500_000) for i in range(300)]
        assert run(TrafficSpikeDetector(T), traffic(rates)) == []

    def test_single_short_burst_is_quiet(self):
        rates = [200_000] * 90 + [8_000_000] * 3 + [200_000] * 30
        assert run(TrafficSpikeDetector(T), traffic(rates)) == []

    def test_small_jump_on_idle_network_is_quiet(self):
        assert run(TrafficSpikeDetector(T), traffic([1000] * 90 + [400_000] * 30)) == []

    def test_no_verdict_without_a_baseline(self):
        assert run(TrafficSpikeDetector(T), traffic([1000] * 20 + [9_000_000] * 30)) == []

    def test_new_level_becomes_normal(self):
        rates = [200_000] * 90 + [5_000_000] * 400
        alerts = run(TrafficSpikeDetector(T), traffic(rates))
        assert alerts[-1].ts < 90 + 130

    def test_long_gap_does_not_hang(self):
        packets = [*traffic([1000] * 90), data(10_000_000_000, 100)]
        assert run(TrafficSpikeDetector(T), packets) == []


class TestArpSpoof:
    def detector(self):
        return ArpSpoofDetector(T, is_gateway=lambda ip: ip == ROUTER)

    def test_gateway_takeover_is_critical(self):
        alerts = run(self.detector(), [arp(0, ROUTER, ROUTER_MAC), arp(10, ROUTER, ATTACKER_MAC)])
        assert [a.severity for a in alerts] == [Severity.CRITICAL]
        assert ROUTER_MAC in alerts[0].summary and ATTACKER_MAC in alerts[0].summary

    def test_attacker_stays_named_while_ownership_flaps(self):
        packets = [arp(i, ROUTER, ATTACKER_MAC if i % 2 else ROUTER_MAC) for i in range(10)]
        alerts = run(self.detector(), packets)
        assert len(alerts) == 9
        assert all(a.summary.startswith(ATTACKER_MAC) for a in alerts)
        assert alerts[-1].evidence[3].observed == "9"

    def test_other_address_is_high(self):
        packets = [arp(0, LAPTOP, LAPTOP_MAC), arp(10, LAPTOP, ATTACKER_MAC)]
        assert [a.severity for a in run(self.detector(), packets)] == [Severity.HIGH]

    def test_reused_address_after_silence_is_quiet(self):
        packets = [arp(0, LAPTOP, LAPTOP_MAC), arp(3600, LAPTOP, ATTACKER_MAC)]
        assert run(self.detector(), packets) == []

    def test_repeats_and_probes_are_quiet(self):
        packets = [arp(i, ROUTER, ROUTER_MAC) for i in range(50)]
        packets += [arp(60, "0.0.0.0", LAPTOP_MAC), arp(61, "0.0.0.0", ATTACKER_MAC)]
        assert run(self.detector(), packets) == []

    def test_mismatched_frame_sender_is_reported(self):
        packets = [
            arp(0, LAPTOP, LAPTOP_MAC),
            arp(1, LAPTOP, ATTACKER_MAC, frame_mac="02:00:00:00:00:77"),
        ]
        assert run(self.detector(), packets)[0].evidence[-1].observed == "02:00:00:00:00:77"


def random_label(i, length=40):
    return hashlib.sha256(str(i).encode()).hexdigest()[:length]


class TestSuspiciousDns:
    def test_tunnel(self):
        packets = [dns(i, f"{random_label(i)}.tunnel.example") for i in range(30)]
        alerts = run(SuspiciousDnsDetector(T), packets)
        assert "tunnel.example" in alerts[0].title and alerts[0].severity == Severity.HIGH

    def test_repeating_one_long_name_is_quiet(self):
        packets = [dns(i, f"{random_label(1)}.cdn.example") for i in range(100)]
        assert run(SuspiciousDnsDetector(T), packets) == []

    def test_long_names_across_unrelated_domains_are_quiet(self):
        packets = [dns(i, f"{random_label(i)}.site{i}.example.com") for i in range(5)]
        packets += [dns(i, f"{random_label(i)}.owner{i}.example") for i in range(30)]
        assert run(SuspiciousDnsDetector(T), packets) == []

    def test_long_but_predictable_names_are_quiet(self):
        packets = [dns(i, f"{'aaaa' * 8}{i}.cdn.example") for i in range(50)]
        assert run(SuspiciousDnsDetector(T), packets) == []

    def test_ordinary_browsing_is_quiet(self):
        packets = [dns(i * 0.5, f"www.shop{i}.example") for i in range(200)]
        assert run(SuspiciousDnsDetector(T), packets) == []

    def test_failed_lookup_burst(self):
        packets = [dns(i, f"{random_label(i, 12)}.example", response=True, rcode=3)
                   for i in range(20)]  # fmt: skip
        alerts = run(SuspiciousDnsDetector(T), packets)
        assert alerts[0].title == f"Many failed lookups from {LAPTOP}"

    @pytest.mark.parametrize("suffix", ["in-addr.arpa", "printer.local", "nas.lan"])
    def test_local_names_and_mdns_are_ignored(self, suffix):
        packets = [dns(i, f"{i}.x{i}.{suffix}", response=True, rcode=3) for i in range(50)]
        assert run(SuspiciousDnsDetector(T), packets) == []
        packets = [dns(i, f"{random_label(i)}.t.example", port=5353) for i in range(50)]
        assert run(SuspiciousDnsDetector(T), packets) == []

    def test_domain_and_entropy_helpers(self):
        assert registered_domain("a.b.example.com") == "example.com"
        assert registered_domain("a.shop.co.uk") == "shop.co.uk"
        assert entropy("aaaa") == 0
        assert entropy("abcd") == 2


def test_every_alert_explains_itself():
    packets = [
        (NewDeviceDetector(T, known=["x"]), [arp(0, ROUTER, ROUTER_MAC)]),
        (PortScanDetector(T), [syn(0, port=i + 1) for i in range(20)]),
        (TrafficSpikeDetector(T), traffic([1000] * 90 + [5_000_000] * 20)),
        (
            ArpSpoofDetector(T, lambda ip: False),
            [arp(0, ROUTER, ROUTER_MAC), arp(1, ROUTER, ATTACKER_MAC)],
        ),
        (SuspiciousDnsDetector(T), [dns(0, f"{random_label(i)}.t.example") for i in range(30)]),
    ]
    for detector, stream in packets:
        alert = run(detector, stream)[0]
        assert alert.evidence and alert.why and alert.benign and alert.next_steps
        assert any(e.threshold for e in alert.evidence), alert.kind
