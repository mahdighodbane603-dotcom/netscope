"""Reads and writes capture files through Scapy's low-level readers."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

from netscope.decoder import SUPPORTED_LINKTYPES
from netscope.models import RawFrame

_MAGICS = {
    b"\xa1\xb2\xc3\xd4", b"\xd4\xc3\xb2\xa1",  # pcap, microseconds
    b"\xa1\xb2\x3c\x4d", b"\x4d\x3c\xb2\xa1",  # pcap, nanoseconds
    b"\x0a\x0d\x0d\x0a",  # pcapng
}  # fmt: skip


class PcapError(ValueError):
    """The file is not a capture we can read. The message is shown to the user."""


def read_pcap(path: Path) -> Iterator[RawFrame]:
    from scapy.error import Scapy_Exception
    from scapy.utils import RawPcapNgReader, RawPcapReader

    with path.open("rb") as handle:
        if handle.read(4) not in _MAGICS:
            raise PcapError("This is not a PCAP or PCAPNG file.")
    try:
        reader = RawPcapReader(str(path))
    except (Scapy_Exception, OSError, EOFError) as error:
        raise PcapError("The capture file header is damaged.") from error

    is_ng = isinstance(reader, RawPcapNgReader)
    seen = 0
    with reader:
        while True:
            try:
                data, meta = next(reader)
            except (StopIteration, EOFError):
                break
            except Exception as error:
                # A capture cut off mid-packet is common; keep what was readable.
                if seen:
                    break
                raise PcapError("The capture file is damaged.") from error
            seen += 1
            linktype = meta.linktype if is_ng else reader.linktype
            if linktype not in SUPPORTED_LINKTYPES:
                raise PcapError(
                    f"Link type {linktype} is not supported. "
                    "NetScope reads Ethernet, raw IP, loopback and Linux cooked captures."
                )
            if is_ng:
                # tshigh/tslow are absent on simple packet blocks, which carry no time.
                ticks = ((meta.tshigh or 0) << 32) | (meta.tslow or 0)
                ts = ticks / (meta.tsresol or 1_000_000)
            else:
                ts = meta.sec + meta.usec / (1e9 if reader.nano else 1e6)
            yield RawFrame(ts=ts, data=data, wire_len=meta.wirelen or len(data), linktype=linktype)


def write_pcap(path: Path, frames: Iterable[RawFrame]) -> int:
    from scapy.utils import RawPcapWriter

    count = 0
    with RawPcapWriter(str(path), linktype=1) as writer:
        writer.write_header(None)
        for frame in frames:
            sec = int(frame.ts)
            writer.write_packet(
                frame.data, sec=sec, usec=int((frame.ts - sec) * 1e6), wirelen=frame.wire_len
            )
            count += 1
    return count
