"""End to end: synthetic frames through the decoder, statistics and detectors."""

from itertools import chain, islice

import pytest

from netscope.analyzer import Analyzer
from netscope.netutil import is_local
from netscope.sources.demo import CYCLE, NAS, ROUTER, TV, DemoNetwork, intruder

START = 1_767_225_600


def analyse(seconds, **options):
    analyzer = Analyzer()
    frames = chain.from_iterable(islice(DemoNetwork(START, **options).seconds(), seconds))
    for frame in frames:
        analyzer.feed(frame)
    return analyzer


@pytest.fixture(scope="module")
def story():
    return analyse(CYCLE + 60)


def test_every_incident_is_found_exactly_once_and_in_order(story):
    guest = intruder(0)
    found = [(a.kind, a.key.split(":", 1)[-1]) for a in story.alerts.alerts]
    assert found == [
        ("new_device", guest.mac),
        ("port_scan", f"{guest.ip}:{NAS.ip}"),
        ("arp_spoof", ROUTER.ip),
        ("suspicious_dns", f"{guest.ip}:data-relay.example"),
        ("traffic_spike", "traffic_spike"),
        ("suspicious_dns", TV.ip),
    ]


def test_a_calm_half_hour_raises_no_alerts():
    assert [a.title for a in analyse(1800, incidents=False).alerts.alerts] == []


def test_inventory(story):
    by_mac = {d.mac: d for d in story.devices.devices.values()}
    assert len(by_mac) == 10
    assert by_mac[ROUTER.mac].role == "gateway"
    assert by_mac[TV.mac].hostname == "living-room-tv"
    assert by_mac[intruder(0).mac].hostname == "ESP-DEMO"


def test_same_seed_gives_the_same_traffic():
    a, b = (list(islice(DemoNetwork(START, seed=3).seconds(), 30)) for _ in range(2))
    assert a == b


def test_only_reserved_addresses_and_names_are_used(story):
    documentation = ("192.0.2.", "198.51.100.", "203.0.113.")
    for ip, _ in story.stats.busiest_hosts(10_000):
        assert ip.startswith(documentation) or is_local(ip), ip
    assert all(name.endswith(".example") for name in story.stats.domains.counts)
