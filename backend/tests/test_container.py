"""The one exception to "listens on this computer only", and what Docker is told."""

import re
import sys
from pathlib import Path

import pytest

from netscope import __main__, container, discovery
from netscope.sources import live

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def started(monkeypatch, tmp_path):
    """Runs the program up to the point where it would listen, and tells where."""
    import uvicorn

    def run(*options):
        seen = {}
        monkeypatch.setattr(uvicorn, "run", lambda app, **how: seen.update(how))
        command = ["netscope", "--no-browser", "--port", "18737", "--data-dir", str(tmp_path)]
        monkeypatch.setattr(sys, "argv", [*command, *options])
        assert __main__.main() == 0
        return seen["host"]

    monkeypatch.setattr(container, "own_network", False)
    return run


def test_listens_on_this_computer_only(started, monkeypatch):
    assert started() == "127.0.0.1"
    monkeypatch.setattr(container, "is_container", lambda: True)
    assert started() == "127.0.0.1"  # being in a container is not enough


def test_the_exception_is_refused_outside_a_container(started, monkeypatch, capsys):
    monkeypatch.setattr(container, "is_container", lambda: False)
    with pytest.raises(SystemExit):
        started("--in-container")
    assert "only inside a container" in capsys.readouterr().err


def test_a_container_says_that_it_cannot_see_the_network(started, monkeypatch):
    monkeypatch.setattr(container, "is_container", lambda: True)
    assert started("--in-container") == "0.0.0.0"
    assert live.capture_problem() == container.NO_NETWORK
    assert live.list_interfaces() == []
    with pytest.raises(discovery.DiscoveryError, match="cannot see your network"):
        discovery.current_target()


def test_docker_offers_the_port_to_this_computer_only():
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    ports = re.findall(r'"([\d.:]+:8737)"', compose)
    assert ports == ["127.0.0.1:8737:8737"]
    assert "network_mode" not in compose and "privileged" not in compose


def test_the_image_gets_listed_files_only():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    rules = [line for line in lines if line and not line.startswith("#")]
    assert rules[0] == "*"
    assert {rule for rule in rules if rule.startswith("!")} == {
        "!pyproject.toml", "!uv.lock", "!README.md", "!LICENSE", "!backend/netscope", "!frontend",
    }  # fmt: skip
