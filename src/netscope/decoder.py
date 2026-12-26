"""Turns raw frames into `Packet` metadata.

Scapy can do this too, but it builds a rich object per layer, which is far too
slow for live traffic. We only need a handful of header fields, so this module
reads them directly with `struct`. The tests build frames with Scapy and check
that both agree.

Network input is untrusted: a malformed frame must never raise out of
`decode()`. It returns None when the frame is unusable, or a partially filled
packet when only the upper layers are damaged.
"""

from __future__ import annotations

import socket
import struct

from netscope.models import ArpInfo, DnsInfo, Packet, RawFrame

_ETH_IPV4, _ETH_IPV6, _ETH_ARP = 0x0800, 0x86DD, 0x0806
_VLAN_TAGS = {0x8100, 0x88A8}
_PROTOCOLS = {1: "icmp", 2: "igmp", 6: "tcp", 17: "udp", 58: "icmp"}
_IPV6_EXTENSIONS = {0, 43, 60}  # hop-by-hop, routing, destination options
_IPV6_FRAGMENT = 44
_DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}  # fmt: skip

# libpcap link types we understand besides Ethernet.
_LINK_NULL, _LINK_ETHERNET, _LINK_LINUX_SLL = 0, 1, 113
_LINK_RAW_IP = {12, 14, 101, 228, 229}
SUPPORTED_LINKTYPES = {_LINK_NULL, _LINK_ETHERNET, _LINK_LINUX_SLL} | _LINK_RAW_IP


def decode(frame: RawFrame) -> Packet | None:
    packet = Packet(ts=frame.ts, length=frame.wire_len)
    data = memoryview(frame.data)
    try:
        ethertype, offset = _decode_link(data, frame.linktype, packet)
    except (struct.error, IndexError):
        return None
    try:
        if ethertype == _ETH_IPV4:
            _decode_ipv4(data[offset:], packet)
        elif ethertype == _ETH_IPV6:
            _decode_ipv6(data[offset:], packet)
        elif ethertype == _ETH_ARP:
            _decode_arp(data[offset:], packet)
    except (struct.error, IndexError, ValueError, OSError):
        pass  # keep what was decoded so far; the bytes still count as traffic
    return packet


def _mac(raw: memoryview) -> str:
    if len(raw) != 6:
        raise IndexError("short MAC")
    return raw.hex(":")


def _decode_link(data: memoryview, linktype: int, packet: Packet) -> tuple[int, int]:
    """Returns (ethertype, offset of the network layer)."""
    if linktype == _LINK_ETHERNET:
        packet.dst_mac, packet.src_mac = _mac(data[0:6]), _mac(data[6:12])
        (ethertype,) = struct.unpack_from("!H", data, 12)
        offset = 14
        while ethertype in _VLAN_TAGS:
            (ethertype,) = struct.unpack_from("!H", data, offset + 2)
            offset += 4
        return ethertype, offset
    if linktype == _LINK_LINUX_SLL:
        if data[4:6] == b"\x00\x06":
            packet.src_mac = _mac(data[6:12])
        return struct.unpack_from("!H", data, 14)[0], 16
    if linktype == _LINK_NULL or linktype in _LINK_RAW_IP:
        offset = 4 if linktype == _LINK_NULL else 0
        return (_ETH_IPV6 if data[offset] >> 4 == 6 else _ETH_IPV4), offset
    raise IndexError(f"unsupported link type {linktype}")


def _decode_arp(data: memoryview, packet: Packet) -> None:
    packet.transport = "arp"
    hw, proto, hw_len, proto_len, op = struct.unpack_from("!HHBBH", data)
    if (hw, proto, hw_len, proto_len) != (1, _ETH_IPV4, 6, 4) or len(data) < 28:
        return
    packet.arp = ArpInfo(
        is_reply=op == 2,
        sender_mac=_mac(data[8:14]),
        sender_ip=socket.inet_ntoa(data[14:18]),
        target_ip=socket.inet_ntoa(data[24:28]),
    )


def _decode_ipv4(data: memoryview, packet: Packet) -> None:
    header_len = (data[0] & 0x0F) * 4
    if data[0] >> 4 != 4 or header_len < 20:
        raise ValueError("bad IPv4 header")
    packet.src_ip = socket.inet_ntoa(data[12:16])
    packet.dst_ip = socket.inet_ntoa(data[16:20])
    packet.transport = _PROTOCOLS.get(data[9], "other")
    fragment_offset = struct.unpack_from("!H", data, 6)[0] & 0x1FFF
    if fragment_offset == 0:  # later fragments carry no transport header
        total_len = struct.unpack_from("!H", data, 2)[0]
        end = total_len if total_len >= header_len else len(data)  # 0 with offloading
        _decode_transport(data[header_len:end], packet)


def _decode_ipv6(data: memoryview, packet: Packet) -> None:
    packet.src_ip = socket.inet_ntop(socket.AF_INET6, data[8:24])
    packet.dst_ip = socket.inet_ntop(socket.AF_INET6, data[24:40])
    next_header, offset = data[6], 40
    while next_header in _IPV6_EXTENSIONS:
        next_header, offset = data[offset], offset + (data[offset + 1] + 1) * 8
    if next_header == _IPV6_FRAGMENT:
        fragment_offset = struct.unpack_from("!H", data, offset + 2)[0] >> 3
        next_header, offset = data[offset], offset + 8
        if fragment_offset:
            packet.transport = _PROTOCOLS.get(next_header, "other")
            return
    packet.transport = _PROTOCOLS.get(next_header, "other")
    _decode_transport(data[offset:], packet)


def _decode_transport(data: memoryview, packet: Packet) -> None:
    if packet.transport == "tcp":
        packet.src_port, packet.dst_port = struct.unpack_from("!HH", data)
        packet.syn, packet.ack = bool(data[13] & 0x02), bool(data[13] & 0x10)
    elif packet.transport == "udp":
        packet.src_port, packet.dst_port = struct.unpack_from("!HH", data)
        ports = {packet.src_port, packet.dst_port}
        if ports & {53, 5353}:
            packet.dns = decode_dns(bytes(data[8:]))
        elif ports == {67, 68}:
            packet.dhcp_hostname = _decode_dhcp_hostname(bytes(data[8:]))


def decode_dns(message: bytes) -> DnsInfo | None:
    """Reads the header and first question. Answers are not needed."""
    if len(message) < 12:
        return None
    _, flags, questions = struct.unpack_from("!HHH", message)
    if questions == 0:
        return None  # typical for mDNS announcements
    try:
        name, offset = _read_name(message, 12)
        (qtype,) = struct.unpack_from("!H", message, offset)
    except (struct.error, IndexError, ValueError):
        return None
    return DnsInfo(
        is_response=bool(flags & 0x8000),
        name=name.lower(),
        qtype=_DNS_TYPES.get(qtype, f"TYPE{qtype}"),
        rcode=flags & 0x000F,
    )


def _read_name(message: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    end = None
    # A name has at most 127 labels, so a pointer loop cannot spin forever.
    for _ in range(128):
        length = message[offset]
        if length == 0:
            return ".".join(labels), end if end is not None else offset + 1
        if length & 0xC0 == 0xC0:
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | message[offset + 1]
            continue
        if length & 0xC0:
            raise ValueError("reserved label type")
        label = message[offset + 1 : offset + 1 + length]
        if len(label) != length:
            raise IndexError("truncated label")
        labels.append(_printable(label))
        offset += 1 + length
    raise ValueError("name too long or pointer loop")


def _printable(raw: bytes) -> str:
    """Attacker-controlled text: keep visible ASCII, replace everything else."""
    return "".join(chr(b) if 0x20 < b < 0x7F else "?" for b in raw)


def _decode_dhcp_hostname(message: bytes) -> str:
    """Option 12 of a client request, e.g. 'living-room-tv'."""
    if len(message) < 240 or message[0] != 1 or message[236:240] != b"\x63\x82\x53\x63":
        return ""
    offset = 240
    while offset + 1 < len(message) and message[offset] != 255:
        if message[offset] == 0:
            offset += 1
            continue
        code, length = message[offset], message[offset + 1]
        if code == 12:
            return _printable(message[offset + 2 : offset + 2 + length])
        offset += 2 + length
    return ""
