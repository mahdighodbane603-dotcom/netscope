"""Which country an address belongs to, looked up in a file that ships with NetScope.

The file is made by `scripts/build_geo.py` from the public statistics of the five
internet registries. They record where the *holder* of an address block is
registered. That is often, but not always, where the server stands: a company
from one country can run servers in many others. The interface says so.
"""

from __future__ import annotations

import ipaddress
import json
import struct
import sys
import zlib
from array import array
from bisect import bisect_right
from functools import lru_cache
from pathlib import Path

_DATA = Path(__file__).parent / "data"
MAGIC = b"NSGEO1"
V6_SHIFT = 64  # only the first half of an IPv6 address is stored


@lru_cache(maxsize=1)
def _tables() -> tuple[str, list[tuple[array, bytes]]]:
    """The country codes, then for IPv4 and IPv6 the block starts and their countries."""
    raw = zlib.decompress((_DATA / "countries.bin").read_bytes())
    if raw[: len(MAGIC)] != MAGIC:
        raise ValueError("countries.bin is damaged")
    offset = len(MAGIC)
    code_bytes, v4, v6 = struct.unpack_from("<HII", raw, offset)
    offset += 10
    codes = raw[offset : offset + code_bytes].decode("ascii")
    offset += code_bytes
    tables = []
    for count, kind, size in ((v4, "I", 4), (v6, "Q", 8)):
        starts = array(kind)
        starts.frombytes(raw[offset : offset + count * size])
        if sys.byteorder == "big":
            starts.byteswap()
        offset += count * size
        tables.append((starts, raw[offset : offset + count]))
        offset += count
    return codes, tables


@lru_cache(maxsize=1)
def places() -> dict[str, list]:
    """Country code -> [name, longitude, latitude]."""
    return json.loads((_DATA / "places.json").read_text(encoding="utf-8"))


@lru_cache(maxsize=20_000)
def country_of(address: str) -> str:
    """Two-letter code, or empty if the address is private, reserved or not assigned."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    if not ip.is_global:
        return ""
    codes, tables = _tables()
    starts, countries = tables[ip.version == 6]
    number = int(ip) if ip.version == 4 else int(ip) >> V6_SHIFT
    position = bisect_right(starts, number) - 1
    if position < 0:
        return ""
    index = countries[position] * 2
    return codes[index : index + 2].strip()
