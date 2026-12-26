"""Reads the unencrypted greeting of TLS connections.

Before encryption starts, the client says which server name it wants and the
server answers with the TLS version it chose. That is metadata, like a DNS name.
The bytes are looked at once and dropped.

What stays invisible: names inside QUIC (HTTP/3), and names hidden with
Encrypted Client Hello, where only a cover name is readable.
"""

from __future__ import annotations

import struct
from collections import OrderedDict

from netscope.models import Packet, TlsHello

VERSIONS = {
    0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}  # fmt: skip
OUTDATED = (0x0300, 0x0301, 0x0302)

_CLIENT, _SERVER = 1, 2
_NAME, _VERSIONS = 0, 43
_MAX_HELLO = 8192


class HelloReader:
    """Joins a greeting that spans several packets, which is common with
    post-quantum keys. Assumes the parts arrive in order; if not, the name is
    simply missing."""

    def __init__(self, limit: int = 1000) -> None:
        self._parts: OrderedDict[tuple, bytes] = OrderedDict()
        self._limit = limit

    def read(self, packet: Packet) -> TlsHello | None:
        data = packet.payload
        starts = len(data) > 5 and data[0] == 0x16 and data[1] == 3 and data[5] in (1, 2)
        if not starts and not self._parts:
            return None
        key = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
        if starts:
            message = bytes(data)
        elif key in self._parts:
            message = self._parts.pop(key) + bytes(data)
        else:
            return None
        needed = 5 + struct.unpack_from("!H", message, 3)[0]
        if len(message) < needed <= _MAX_HELLO:
            self._parts[key] = message
            if len(self._parts) > self._limit:
                self._parts.popitem(last=False)
            return None
        return parse_hello(message[5:needed])


def parse_hello(message: bytes) -> TlsHello | None:
    try:
        return _parse(message)
    except (struct.error, IndexError):
        return None


def _parse(message: bytes) -> TlsHello | None:
    kind = message[0]
    if kind not in (_CLIENT, _SERVER):
        return None
    (version,) = struct.unpack_from("!H", message, 4)
    offset = 38 + 1 + message[38]  # after the random bytes and the session id
    if kind == _CLIENT:
        offset += 2 + struct.unpack_from("!H", message, offset)[0]
        offset += 1 + message[offset]
    else:
        offset += 3
    name = ""
    if offset + 2 <= len(message):
        end = min(offset + 2 + struct.unpack_from("!H", message, offset)[0], len(message))
        offset += 2
        while offset + 4 <= end:
            extension, length = struct.unpack_from("!HH", message, offset)
            body = message[offset + 4 : offset + 4 + length]
            offset += 4 + length
            if extension == _NAME and kind == _CLIENT and len(body) > 5:
                name = _host_name(body[5 : 5 + struct.unpack_from("!H", body, 3)[0]])
            elif extension == _VERSIONS and kind == _SERVER and len(body) >= 2:
                (version,) = struct.unpack_from("!H", body)
    return TlsHello(kind == _SERVER, name, version if kind == _SERVER else 0)


def _host_name(raw: bytes) -> str:
    """Text from the network: anything that is not a plausible name is dropped."""
    text = raw.decode("ascii", "replace").lower()
    allowed = text and len(text) <= 253 and all(c.isalnum() or c in ".-_" for c in text)
    return text if allowed and text.isascii() else ""
