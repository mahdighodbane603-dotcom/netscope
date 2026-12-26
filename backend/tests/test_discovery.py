"""Discovery is tested with recorded formats; no test touches the network."""

import ipaddress
from pathlib import Path

import pytest

from netscope import discovery
from netscope.discovery import DiscoveryError, Target, parse_neighbours, target_for

WINDOWS_FRENCH = """
Interface : 10.0.0.5 --- 0x7
  Adresse Internet      Adresse physique      Type
  10.0.0.1              02-AA-bb-cc-dd-01     dynamique
  10.0.0.255            ff-ff-ff-ff-ff-ff     statique
  224.0.0.22            01-00-5e-00-00-16     statique
"""
LINUX = """10.0.0.1 dev eth0 lladdr 02:aa:bb:cc:dd:01 REACHABLE
10.0.0.9 dev eth0  FAILED
"""
MACOS = """? (10.0.0.1) at 2:aa:bb:c:dd:1 on en0 ifscope [ethernet]
? (10.0.0.7) at (incomplete) on en0 ifscope [ethernet]
"""


@pytest.mark.parametrize(
    ("text", "mac"),
    [
        (WINDOWS_FRENCH, "02:aa:bb:cc:dd:01"),
        (LINUX, "02:aa:bb:cc:dd:01"),
        (MACOS, "02:aa:bb:0c:dd:01"),
    ],
)
def test_neighbour_tables(text, mac):
    assert parse_neighbours(text) == [("10.0.0.1", mac)]


def test_scan_range_is_capped_and_private():
    assert str(target_for("10.1.2.3", "", "255.0.0.0").network) == "10.1.2.0/24"
    assert str(target_for("192.168.1.9", "", "255.255.255.192").network) == "192.168.1.0/26"
    for ip in ("203.0.113.9", "127.0.0.1", "169.254.3.4"):
        with pytest.raises(DiscoveryError):
            target_for(ip, "", "255.255.255.0")


def test_scan_pings_only_the_subnet_and_adds_this_computer(monkeypatch):
    pinged = []
    monkeypatch.setattr(discovery, "_ping", pinged.append)
    neighbours = [("10.0.0.1", "02:00:00:00:00:01"), ("10.9.9.9", "02:00:00:00:00:99")]
    monkeypatch.setattr(discovery, "read_neighbours", lambda: neighbours)
    own = "02:00:00:00:00:05"
    target = Target("10.0.0.5", own, ipaddress.ip_network("10.0.0.0/29"))
    assert discovery.scan(target) == [("10.0.0.1", "02:00:00:00:00:01"), ("10.0.0.5", own)]
    assert sorted(pinged) == [f"10.0.0.{n}" for n in (1, 2, 3, 4, 6)]


def test_system_tools_are_never_taken_from_the_current_folder(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for name in ("ping", "ping.exe"):
        (tmp_path / name).write_text("planted")
    path = discovery.system_tool("ping")
    assert Path(path).is_absolute() and tmp_path not in Path(path).parents
