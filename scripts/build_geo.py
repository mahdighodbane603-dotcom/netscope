"""Builds the offline map data that ships with NetScope.

    python scripts/build_geo.py delegated-stats.txt ne_110m_admin_0_countries.geojson

Sources, downloaded by hand from their official sites:

* NRO extended allocation and assignment reports (all five registries),
  https://ftp.ripe.net/pub/stats/ripencc/nro-stats/latest/nro-delegated-stats
* Natural Earth 1:110m countries (public domain), https://www.naturalearthdata.com

Writes backend/netscope/data/{countries.bin,places.json} and frontend/data/world.json.
"""

from __future__ import annotations

import ipaddress
import json
import struct
import sys
import zlib
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from netscope.geo import MAGIC, V6_SHIFT  # noqa: E402

DATA, WEB = ROOT / "backend/netscope/data", ROOT / "frontend/data"
WIDTH, HEIGHT = 1000, 500  # equirectangular: x and y follow longitude and latitude directly
SOUTH = -58  # leaves out Antarctica

# Too small for the 1:110m map, but home to servers. Name, longitude, latitude.
SMALL = {
    "AD": ("Andorra", 1.6, 42.5), "AE": ("United Arab Emirates", 54.0, 24.0),
    "AG": ("Antigua and Barbuda", -61.8, 17.1), "AI": ("Anguilla", -63.1, 18.2),
    "AW": ("Aruba", -70.0, 12.5), "BB": ("Barbados", -59.5, 13.2), "BH": ("Bahrain", 50.6, 26.0),
    "BM": ("Bermuda", -64.8, 32.3), "CV": ("Cabo Verde", -23.6, 15.1),
    "CW": ("Curaçao", -69.0, 12.2), "DM": ("Dominica", -61.4, 15.4),
    "GD": ("Grenada", -61.7, 12.1), "GG": ("Guernsey", -2.6, 49.5),
    "GI": ("Gibraltar", -5.35, 36.1), "GP": ("Guadeloupe", -61.6, 16.2),
    "GU": ("Guam", 144.8, 13.4), "HK": ("Hong Kong", 114.2, 22.3),
    "IM": ("Isle of Man", -4.5, 54.2), "JE": ("Jersey", -2.1, 49.2),
    "KM": ("Comoros", 43.3, -11.7), "KN": ("Saint Kitts and Nevis", -62.7, 17.3),
    "KY": ("Cayman Islands", -81.3, 19.3), "LC": ("Saint Lucia", -61.0, 13.9),
    "LI": ("Liechtenstein", 9.55, 47.2), "MC": ("Monaco", 7.4, 43.7), "MO": ("Macao", 113.5, 22.2),
    "MQ": ("Martinique", -61.0, 14.6), "MT": ("Malta", 14.4, 35.9),
    "MU": ("Mauritius", 57.6, -20.3), "MV": ("Maldives", 73.5, 4.2),
    "PF": ("French Polynesia", -149.4, -17.7), "RE": ("Réunion", 55.5, -21.1),
    "SC": ("Seychelles", 55.5, -4.7), "SG": ("Singapore", 103.8, 1.35),
    "SM": ("San Marino", 12.5, 43.9), "ST": ("São Tomé and Príncipe", 6.6, 0.2),
    "TO": ("Tonga", -175.2, -21.2), "VA": ("Vatican City", 12.45, 41.9),
    "VC": ("Saint Vincent and the Grenadines", -61.2, 13.3),
    "VG": ("British Virgin Islands", -64.6, 18.4), "VI": ("U.S. Virgin Islands", -64.9, 18.3),
    "WS": ("Samoa", -172.1, -13.8),
}  # fmt: skip


def read_blocks(path: Path) -> tuple[list, list]:
    """(first, one past the last, country) for IPv4 and IPv6, sorted."""
    v4, v6 = [], []
    with path.open(encoding="ascii", errors="replace") as file:
        for line in file:
            parts = line.split("|")
            if len(parts) < 7 or parts[6].strip() not in ("allocated", "assigned"):
                continue
            country = parts[1]
            if len(country) != 2 or not country.isalpha() or country == "ZZ":
                continue
            if parts[2] == "ipv4":
                first = int(ipaddress.IPv4Address(parts[3]))
                v4.append((first, first + int(parts[4]), country))
            elif parts[2] == "ipv6" and int(parts[4]) <= V6_SHIFT:
                first = int(ipaddress.IPv6Address(parts[3])) >> V6_SHIFT
                v6.append((first, first + (1 << (V6_SHIFT - int(parts[4]))), country))
    return sorted(v4), sorted(v6)


def merge(blocks: list) -> list[tuple[int, str]]:
    """Start of each stretch and its country. Gaps get the country '  '."""
    result: list[tuple[int, str]] = []
    end = 0
    for first, after, country in blocks:
        if first > end or not result:
            result.append((end, "  "))
        first = max(first, end)
        if after <= first:
            continue
        if result[-1][0] == first:
            result.pop()
        if not result or result[-1][1] != country:
            result.append((first, country))
        end = after
    result.append((end, "  "))
    return result


def write_countries(path: Path) -> None:
    v4, v6 = (merge(blocks) for blocks in read_blocks(path))
    v4 = [entry for entry in v4 if entry[0] < 2**32]
    codes = sorted({code for table in (v4, v6) for _, code in table})
    index = {code: number for number, code in enumerate(codes)}
    if len(codes) > 256:
        raise SystemExit("Too many country codes for one byte")
    raw = bytearray(MAGIC + struct.pack("<HII", len(codes) * 2, len(v4), len(v6)))
    raw += "".join(codes).encode("ascii")
    for table, kind in ((v4, "I"), (v6, "Q")):
        starts = array(kind, [start for start, _ in table])
        if sys.byteorder == "big":
            starts.byteswap()
        raw += starts.tobytes() + bytes(index[code] for _, code in table)
    target = DATA / "countries.bin"
    target.write_bytes(zlib.compress(bytes(raw), 9))
    print(f"{target.name}: {len(v4)} + {len(v6)} blocks, {target.stat().st_size / 1e3:.0f} kB")


def project(longitude: float, latitude: float) -> tuple[float, float]:
    return (longitude + 180) / 360 * WIDTH, (90 - latitude) / 180 * HEIGHT


def outline(geometry: dict) -> str:
    shapes = geometry["coordinates"]
    if geometry["type"] == "Polygon":
        shapes = [shapes]
    path = ""
    for shape in shapes:
        for ring in shape:
            points = []
            for longitude, latitude in ring:
                x, y = project(longitude, latitude)
                point = f"{x:.1f} {y:.1f}"
                if not points or points[-1] != point:
                    points.append(point)
            if len(points) > 3:
                path += "M" + "L".join(points) + "Z"
    return path


def write_map(path: Path) -> None:
    places = {code: list(place) for code, place in SMALL.items()}
    shapes = []
    for feature in json.loads(path.read_text(encoding="utf-8"))["features"]:
        facts = feature["properties"]
        # ISO_A2 is -99 for a few countries for reasons of their own; _EH has all.
        code = facts["ISO_A2"] if facts["ISO_A2"] != "-99" else facts["ISO_A2_EH"]
        if facts["NAME"] == "Antarctica":
            continue
        shapes.append({"code": code if code != "-99" else "", "path": outline(feature["geometry"])})
        if code != "-99":
            name = facts["NAME_LONG"]
            places[code] = [name, round(facts["LABEL_X"], 1), round(facts["LABEL_Y"], 1)]
    WEB.mkdir(exist_ok=True)
    height = round(project(0, SOUTH)[1])
    world = {"width": WIDTH, "height": height, "countries": shapes}
    for target, content in ((DATA / "places.json", dict(sorted(places.items()))),
                            (WEB / "world.json", world)):  # fmt: skip
        text = json.dumps(content, ensure_ascii=False, separators=(",", ":"))
        target.write_text(text + "\n", encoding="utf-8", newline="\n")
        print(f"{target.name}: {len(content)} entries, {target.stat().st_size / 1e3:.0f} kB")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    DATA.mkdir(exist_ok=True)
    write_countries(Path(sys.argv[1]))
    write_map(Path(sys.argv[2]))
