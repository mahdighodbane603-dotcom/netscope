"""Frames are built by Scapy, so two independent implementations must agree."""

import random

import pytest
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, CookedLinux, Dot1Q, Ether

from netscope.decoder import decode, decode_dns
from netscope.models import RawFrame

A, B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"
ETH = Ether(src=A, dst=B)


def parse(layers, linktype=1):
    raw = bytes(layers)
    return decode(RawFrame(1.5, raw, len(raw), linktype))


def test_tcp_syn_and_syn_ack():
    p = parse(ETH / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=443, flags="S"))
    assert (p.src_mac, p.dst_mac, p.src_ip, p.dst_ip) == (A, B, "10.0.0.1", "10.0.0.2")
    assert (p.transport, p.src_port, p.dst_port, p.syn, p.ack) == ("tcp", 1234, 443, True, False)
    p = parse(ETH / IP() / TCP(flags="SA"))
    assert (p.syn, p.ack) == (True, True)


def test_wire_length_wins_over_captured_length():
    raw = bytes(ETH / IP() / TCP())
    assert decode(RawFrame(0, raw, 1514)).length == 1514


def test_vlan_tag_is_skipped():
    p = parse(ETH / Dot1Q(vlan=5) / Dot1Q(vlan=6) / IP(src="10.0.0.1") / UDP(sport=1, dport=2))
    assert (p.src_ip, p.src_port, p.dst_port) == ("10.0.0.1", 1, 2)


def test_ipv6_with_extension_header():
    p = parse(ETH / IPv6(src="fe80::1", dst="fe80::2") / IPv6ExtHdrHopByHop() / UDP(dport=9))
    assert (p.src_ip, p.transport, p.dst_port) == ("fe80::1", "udp", 9)


def test_ipv4_options_and_later_fragments():
    p = parse(ETH / IP(options=[b"\x01\x01\x01\x01"]) / UDP(sport=7, dport=9))
    assert (p.src_port, p.dst_port) == (7, 9)
    p = parse(ETH / IP(frag=10, proto=17) / b"\x00\x35\x00\x35 not a header")
    assert (p.transport, p.src_port) == ("udp", 0)


def test_icmp_and_arp():
    assert parse(ETH / IP() / ICMP()).transport == "icmp"
    p = parse(ETH / ARP(op=2, hwsrc=A, psrc="10.0.0.1", pdst="10.0.0.2"))
    assert (p.arp.is_reply, p.arp.sender_mac, p.arp.sender_ip) == (True, A, "10.0.0.1")
    assert p.src_ip == ""


def test_dns_query_and_nxdomain():
    p = parse(ETH / IP() / UDP(sport=5000, dport=53) / DNS(qd=DNSQR(qname="WWW.Example.COM")))
    assert (p.dns.name, p.dns.qtype, p.dns.is_response) == ("www.example.com", "A", False)
    answer = DNS(qr=1, rcode=3, qd=DNSQR(qname="nope.example", qtype="AAAA"))
    p = parse(ETH / IP() / UDP(sport=53, dport=5000) / answer)
    assert p.dns.is_nxdomain and p.dns.qtype == "AAAA"


def test_dns_over_tcp():
    port = IP() / TCP(sport=5000, dport=53, flags="PA")
    query = bytes(DNS(rd=1, qd=DNSQR(qname="big.example", qtype="TXT")))
    with_length = len(query).to_bytes(2) + query
    for payload in (with_length, query, with_length + with_length):
        p = parse(ETH / port / payload)
        assert (p.dns.name, p.dns.qtype, p.dns.is_response) == ("big.example", "TXT", False)
    # An answer that continues in the next segment.
    answer = bytes(
        DNS(qr=1, qd=DNSQR(qname="a.example"), an=DNSRR(rrname="a.example", rdata="1.2.3.4"))
    )
    p = parse(ETH / IP() / TCP(sport=53, dport=5000) / ((9000).to_bytes(2) + answer))
    assert p.dns.is_response and p.dns.addresses == ("1.2.3.4",)


def test_the_middle_of_a_long_dns_answer_is_not_a_message():
    rng = random.Random(7)
    port = ETH / IP() / TCP(sport=53, dport=5000)
    for _ in range(300):
        assert parse(port / rng.randbytes(200)).dns is None
    assert parse(port / b"\x00").dns is None and parse(port).dns is None


def test_dns_response_with_compressed_answer():
    message = DNS(qr=1, qd=DNSQR(qname="a.example"), an=DNSRR(rrname="a.example", rdata="1.2.3.4"))
    assert decode_dns(bytes(message)).name == "a.example"


def test_dns_pointer_loop_is_rejected():
    header = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    assert decode_dns(header + b"\xc0\x0c\x00\x01\x00\x01") is None


def test_dns_control_characters_are_neutralised():
    header = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    assert decode_dns(header + b"\x04a\x00\x1b\n\x00\x00\x01\x00\x01").name == "a???"


def test_dhcp_hostname():
    options = [("message-type", "request"), ("hostname", b"living-room-tv"), "end"]
    p = parse(
        ETH
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(op=1)
        / DHCP(options=options)
    )
    assert p.device_name == "living-room-tv"


def test_other_link_types():
    ip = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(dport=9)
    assert parse(ip, linktype=101).dst_port == 9
    assert parse(b"\x02\x00\x00\x00" + bytes(ip), linktype=0).src_ip == "10.0.0.1"
    assert parse(CookedLinux(src=b"\x02\0\0\0\0\x0a", lladdrlen=6) / ip, 113).src_ip == "10.0.0.1"
    assert parse(ip, linktype=147) is None


@pytest.mark.parametrize("size", [0, 5, 13])
def test_too_short_for_a_link_header(size):
    assert decode(RawFrame(0, bytes(size), size)) is None


def test_random_damage_never_raises():
    rng = random.Random(1)
    seeds = [
        bytes(ETH / IP() / UDP(sport=5000, dport=53) / DNS(qd=DNSQR(qname="a.b.example"))),
        bytes(ETH / IPv6() / IPv6ExtHdrHopByHop() / TCP()),
        bytes(ETH / ARP()),
        bytes(ETH / IP() / UDP(sport=68, dport=67) / BOOTP() / DHCP(options=[("hostname", b"x")])),
    ]
    for _ in range(20_000):
        raw = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 6)):
            raw[rng.randrange(len(raw))] = rng.randrange(256)
        raw = bytes(raw[: rng.randint(0, len(raw))])
        for linktype in (1, 0, 101, 113):
            decode(RawFrame(0, raw, len(raw), linktype))
