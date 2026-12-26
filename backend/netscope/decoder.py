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

import re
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
_MAX_ANSWERS = 20
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f-]{27}", re.I)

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
        header_len = (data[12] >> 4) * 4
        if len(data) > header_len:
            packet.payload = data[header_len:]
            if packet.src_port == 53 or packet.dst_port == 53:
                packet.dns = _decode_dns_over_tcp(bytes(packet.payload))
    elif packet.transport == "udp":
        packet.src_port, packet.dst_port = struct.unpack_from("!HH", data)
        ports = {packet.src_port, packet.dst_port}
        if ports & {53, 5353}:
            message = bytes(data[8:])
            packet.dns = decode_dns(message)
            if packet.src_port == 5353:
                packet.device_name = _decode_mdns_name(message)
        elif ports == {67, 68}:
            packet.device_name = _decode_dhcp_hostname(bytes(data[8:]))


def decode_dns(message: bytes) -> DnsInfo | None:
    """Reads the header, the first question and the addresses in the answer."""
    if len(message) < 12:
        return None
    _, flags, questions, answers = struct.unpack_from("!HHHH", message)
    if questions == 0:
        return None  # typical for mDNS announcements
    try:
        name, offset = _read_name(message, 12)
        (qtype,) = struct.unpack_from("!H", message, offset)
    except (struct.error, IndexError, ValueError):
        return None
    addresses: tuple[str, ...] = ()
    if flags & 0x8000 and answers and questions == 1:
        found = _read_addresses(message, offset + 4, min(answers, _MAX_ANSWERS))
        addresses = tuple(ip for _, ip in found)
    return DnsInfo(
        is_response=bool(flags & 0x8000),
        name=name.lower(),
        qtype=_DNS_TYPES.get(qtype, f"TYPE{qtype}"),
        rcode=flags & 0x000F,
        addresses=addresses,
    )


def _decode_dns_over_tcp(data: bytes) -> DnsInfo | None:
    """The first message in a segment. Over TCP, two bytes with its length come first.

    A segment can also start in the middle of a long answer. Those bytes mean nothing
    here, so only something that is clearly a question or an answer counts.
    """
    for start in (2, 0):  # some programs send the length on its own
        message = data[start:]
        if len(message) < 12:
            continue
        if start and int.from_bytes(data[:2]) < 12:
            continue
        flags, questions = struct.unpack_from("!HH", message, 2)
        if questions != 1 or flags & 0x7840:  # opcode and the bit that is always zero
            continue
        try:
            _, end = _read_name(message, 12)
            qtype, qclass = struct.unpack_from("!HH", message, end)
        except (struct.error, IndexError, ValueError):
            continue
        if qclass == 1 and qtype in _DNS_TYPES:
            return decode_dns(message)
    return None


def _read_addresses(message: bytes, offset: int, count: int) -> list[tuple[str, str]]:
    """(name, address) of the A and AAAA records, up to the first damaged one."""
    found = []
    try:
        for _ in range(count):
            name, offset = _read_name(message, offset)
            kind, _, _, length = struct.unpack_from("!HHIH", message, offset)
            data = message[offset + 10 : offset + 10 + length]
            offset += 10 + length
            if kind == 1 and len(data) == 4:
                found.append((name, socket.inet_ntoa(data)))
            elif kind == 28 and len(data) == 16:
                found.append((name, socket.inet_ntop(socket.AF_INET6, data)))
    except (struct.error, IndexError, ValueError):
        pass
    return found


def _decode_mdns_name(message: bytes) -> str:
    """The sender's own name, e.g. 'living-room-tv' from 'living-room-tv.local'."""
    if len(message) < 12:
        return ""
    _, flags, questions, answers, authority, more = struct.unpack_from("!HHHHHH", message)
    if questions or not flags & 0x8000:
        return ""
    for name, _ in _read_addresses(message, 12, min(answers + authority + more, _MAX_ANSWERS)):
        label = name.removesuffix(".local")
        # Phones announce random names on purpose, to avoid being recognised.
        if label != name and "." not in label and not _UUID.fullmatch(label):
            return label[:60]
    return ""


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
