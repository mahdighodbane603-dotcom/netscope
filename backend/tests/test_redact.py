import json
import re

import pytest

from netscope.redact import Redactor
from netscope.session import Session, build_snapshot
from netscope.sources.demo import HOME, intruder
from test_demo import START, analyse


@pytest.mark.parametrize(
    "secret",
    [
        "192.168.7.42",
        "02:ab:cd:ef:01:23",
        "fe80::1c2d:3e4f",
        "2001:db8::7",
        "mail.private.example",
        "q7x1…9zk.tunnel.example",
        "we/ird'name.private.example",
    ],
)
def test_secrets_disappear_wherever_they_stand(secret):
    redactor = Redactor()
    for text in (secret, f"from {secret}.", f"{secret}: 5", f"({secret})", f"a → {secret}, b"):
        masked = redactor.apply({"summary": text})["summary"]
        assert secret not in masked
        assert "private" not in masked and "tunnel" not in masked


def test_stand_ins_are_consistent_within_a_run_only():
    a, b = Redactor(), Redactor()
    assert a.apply("192.168.1.1") == a.apply("192.168.1.1") != b.apply("192.168.1.1")


def test_ordinary_text_and_control_fields_survive():
    snapshot = {
        "status": "running",
        "summary": "25 Mbit/s, 1.5 bits/char, 20, 21, … at 80%",
        "vendor": "Samsung Electronics Co.,Ltd",
        "hostname": "",
        "bytes": 5,
    }
    assert Redactor().apply(snapshot) == snapshot


def test_a_full_snapshot_contains_no_identity():
    session = Session("pcap", "home.pcap", analyse(700))
    raw = json.dumps(build_snapshot(session, 300), ensure_ascii=False)
    masked = json.dumps(Redactor().apply(json.loads(raw)), ensure_ascii=False)
    for host in [*HOME, intruder(0)]:
        for secret in (host.ip, host.mac, host.name):
            assert secret not in masked
    assert ".example" in raw and ".example" not in masked
    assert not re.search(r"\d+\.\d+\.\d+\.\d+", masked)
    assert str(START)[:5] in masked  # timestamps are kept
