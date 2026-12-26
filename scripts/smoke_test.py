"""Starts NetScope the way a user does and checks that it really works.

    python scripts/smoke_test.py ./start.sh               demo mode
    sudo python scripts/smoke_test.py ./start.sh --live   captures real packets

`--live` listens on the default network adapter for a few seconds while this script
opens one web page. It never scans.
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 8799


def main() -> int:
    live = "--live" in sys.argv
    launcher = [a for a in sys.argv[1:] if a != "--live"]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
        command = [
            *launcher, "--no-browser", "--port", str(PORT), "--data-dir", str(Path(data) / "data"),
        ]  # fmt: skip
        if not live:
            command.append("--demo")
        process = subprocess.Popen(
            command, cwd=ROOT, stdout=subprocess.PIPE, text=True, start_new_session=True
        )
        try:
            check(process, live)
        finally:
            stop(process)
    print("NetScope started, worked and stopped.")
    return 0


def stop(process: subprocess.Popen) -> None:
    """The launcher starts further programs, and all of them have to end."""
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(process.pid)], stdout=subprocess.DEVNULL
        )
    else:
        os.killpg(process.pid, signal.SIGINT)  # what Ctrl+C in a terminal does
    process.wait(timeout=20)


def check(process: subprocess.Popen, live: bool) -> None:
    link = None
    for line in process.stdout:
        if link := re.search(r"token=(\S+)", line):
            break
    assert link, "NetScope ended without printing its link"

    def call(path: str, body: dict | None = None):
        request = urllib.request.Request(
            f"http://127.0.0.1:{PORT}{path}",
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {link[1]}", "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=20) as answer:
            text = answer.read().decode()
        return json.loads(text) if path.startswith("/api") else text

    for _ in range(100):
        try:
            page = call("/")
            break
        except OSError:
            time.sleep(0.2)
    assert "<title>" in page and "NetScope" in page

    if live:
        cards = call("/api/interfaces")["interfaces"]
        card = next(c for c in cards if c["recommended"])
        call("/api/sessions", {"mode": "live", "interface": card["id"]})
        time.sleep(2)
        urllib.request.urlopen("https://example.com", timeout=20).read()
        time.sleep(3)
    else:
        time.sleep(3)
    state = call("/api/state")
    print(f"{state['mode']}: {state['status']}, {state['packets']} packets, "
          f"{len(state['devices'])} devices, {len(state['alerts'])} alerts")  # fmt: skip
    assert state["status"] == "running", state["error"]
    assert state["packets"] > (5 if live else 10_000)
    assert live or state["alerts"]


if __name__ == "__main__":
    sys.exit(main())
