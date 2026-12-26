"""Uses Wireshark's command-line tool TShark to look inside saved packets.

Wireshark is optional. Everything here works on files, never on the network.
How the program is started matters, because filters come from the user and packet
contents from anyone:

* the program is found by its absolute path, never through a shell
* every argument is a separate list item, so a filter cannot become an option
  or a command
* name lookups are off, and an empty configuration folder keeps out the plugins
  and settings of the user's own Wireshark
* it gets a short list of environment variables, a time limit and an output limit
* its output is parsed as untrusted text
"""

from __future__ import annotations

import contextlib
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from functools import cached_property
from pathlib import Path
from threading import BoundedSemaphore, Lock, Timer

from netscope.files import give_to_user

TIMEOUT = 60
_APP_PATH = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Wireshark.exe"
MAX_OUTPUT = 20 * 1024 * 1024
MAX_FILTER = 500
_FOLLOW_LIMIT = 200_000  # bytes of a conversation shown at once
_PASSED_ON = (
    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "APPDATA", "LOCALAPPDATA",
    "USERPROFILE", "HOME", "LANG", "LC_ALL",
)  # fmt: skip
# Source and destination are kept apart, or TShark puts an arrow between them.
_COLUMNS = (
    ("source", "%s"), ("number", "%m"), ("destination", "%d"),
    ("ts", "%Cus:frame.time_epoch:0:R"), ("protocol", "%p"), ("length", "%L"),
    ("tcp", "%Cus:tcp.stream:0:R"), ("udp", "%Cus:udp.stream:0:R"), ("info", "%i"),
)  # fmt: skip
_COLUMN_OPTION = "gui.column.format:" + ",".join(f'"{n}","{f}"' for n, f in _COLUMNS)


class WiresharkError(RuntimeError):
    """Shown to the user."""


class FilterError(WiresharkError):
    """TShark does not understand the display filter."""


def check_filter(text: str) -> str:
    text = text.strip()
    if len(text) > MAX_FILTER or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise FilterError(f"A filter has at most {MAX_FILTER} characters on one line.")
    return text


def _installed_folder() -> Path | None:
    """Where Wireshark's own installer says it went, for people who chose another folder.

    Only the part of the registry that needs administrator rights is read, so another
    program cannot point NetScope to a fake.
    """
    if sys.platform != "win32":
        return None
    import winreg

    try:
        found = winreg.QueryValue(winreg.HKEY_LOCAL_MACHINE, _APP_PATH)
    except OSError:
        return None
    return Path(found.strip('"')).parent if found else None


def _folders() -> Iterator[Path]:
    if chosen := os.environ.get("NETSCOPE_WIRESHARK"):
        yield Path(chosen)
    for name in ("ProgramFiles", "ProgramFiles(x86)"):
        if base := os.environ.get(name):
            yield Path(base) / "Wireshark"
    if folder := _installed_folder():
        yield folder
    if sys.platform == "darwin":
        yield Path("/Applications/Wireshark.app/Contents/MacOS")
    # Not `shutil.which`: on Windows it also looks in the current folder.
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry and Path(entry).is_absolute():
            yield Path(entry)


def find_program(name: str) -> Path | None:
    file = f"{name}.exe" if sys.platform == "win32" else name
    for folder in _folders():
        candidate = folder / file
        if candidate.is_absolute() and candidate.is_file():
            return candidate
    return None


class Wireshark:
    def __init__(self) -> None:
        self._slots = BoundedSemaphore(3)
        self._running: set[subprocess.Popen] = set()
        self._lock = Lock()
        self._config = tempfile.TemporaryDirectory(prefix="netscope-tshark-")
        give_to_user(Path(self._config.name))

    @cached_property
    def tshark(self) -> Path | None:
        return find_program("tshark")

    @cached_property
    def gui(self) -> Path | None:
        return find_program("wireshark" if sys.platform.startswith("linux") else "Wireshark")

    @cached_property
    def version(self) -> str:
        """For example "5.0.1", or empty without TShark."""
        if not self.tshark:
            return ""
        with contextlib.suppress(WiresharkError, StopIteration):
            match = re.search(r"\d+(\.\d+)+", next(self._lines("--version")))
            return match[0] if match else ""
        return ""

    def look_again(self) -> None:
        """Forgets what was found, for example after Wireshark was installed."""
        for name in ("tshark", "gui", "version"):
            self.__dict__.pop(name, None)

    def close(self) -> None:
        with self._lock:
            for process in self._running:
                process.kill()
        self._config.cleanup()

    # -- questions about a file --------------------------------------------------

    def packets(self, path: Path, text: str, offset: int, limit: int) -> tuple[list[dict], bool]:
        """One page of the packet list, and whether more packets follow."""
        arguments = ["-r", str(path), "-o", _COLUMN_OPTION, "-T", "tabs"]
        if text := check_filter(text):
            arguments += ["-Y", text]
        found: list[dict] = []
        with contextlib.closing(self._lines(*arguments)) as lines:
            for index, line in enumerate(lines):
                if index < offset:
                    continue
                if len(found) == limit:
                    return found, True  # closing the generator ends TShark
                if packet := _packet(line):
                    found.append(packet)
        return found, False

    def packet(self, path: Path, number: int) -> dict:
        """The protocol layers of one packet, and its bytes."""
        # Reading stops at this packet, but starts at the first one: TShark needs
        # the packets before it to understand it.
        select = ["-r", str(path), "-c", str(number), "-Y", f"frame.number == {number}"]
        layers = parse_layers("\n".join(self._lines(*select, "-T", "pdml")))
        if not layers:
            raise WiresharkError("That packet is not in the file.")
        raw = "\n".join(self._lines(*select, "-T", "jsonraw", "-j", "frame"))
        match = re.search(r'"frame_raw":\s*\[\s*"([0-9a-f]*)"', raw)
        return {"number": number, "layers": layers, "bytes": match[1] if match else ""}

    def conversation(self, path: Path, transport: str, stream: int) -> dict:
        """What both sides sent, in order."""
        if transport not in ("tcp", "udp"):
            raise WiresharkError("Only TCP and UDP conversations can be followed.")
        nodes, parts, size, cut = ["", ""], [], 0, False
        question = f"follow,{transport},raw,{int(stream)}"
        with contextlib.closing(self._lines("-r", str(path), "-q", "-z", question)) as lines:
            for line in lines:
                if match := re.match(r"Node ([01]): (.*)", line):
                    nodes[int(match[1])] = match[2]
                elif re.fullmatch(r"\t?(?:[0-9a-f]{2})+", line):
                    side = int(line.startswith("\t"))
                    data = bytes.fromhex(line.strip())[: _FOLLOW_LIMIT - size]
                    size += len(data)
                    text = _readable(data)
                    if parts and parts[-1]["side"] == side:
                        parts[-1]["text"] += text
                    else:
                        parts.append({"side": side, "text": text})
                    if size >= _FOLLOW_LIMIT:
                        cut = True
                        break
        return {"client": nodes[0], "server": nodes[1], "parts": parts, "cut": cut}

    def protocols(self, path: Path) -> dict:
        """Which protocols the file contains, layer by layer, and what TShark noticed."""
        lines = list(self._lines("-r", str(path), "-q", "-z", "io,phs", "-z", "expert"))
        return {"tree": _tree(lines), "notes": _notes(lines)}

    def open(self, path: Path, text: str) -> None:
        """Shows the file in the Wireshark window, with the user's own settings."""
        if not self.gui:
            raise WiresharkError("The Wireshark program was not found on this computer.")
        arguments = [str(self.gui), "-r", str(path)]
        if text := check_filter(text):
            self.packets(path, text, 0, 1)  # reports a wrong filter here
            arguments += ["-Y", text]
        subprocess.Popen(
            arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True, **_ordinary_user(),
        )  # fmt: skip

    # -- running TShark ----------------------------------------------------------

    def _lines(self, *arguments: str) -> Iterator[str]:
        if not self.tshark:
            raise WiresharkError("Wireshark is not installed on this computer.")
        if not self._slots.acquire(timeout=20):
            raise WiresharkError("TShark is still busy with earlier questions. Try again soon.")
        try:
            yield from self._run([str(self.tshark), "-n", *arguments])
        finally:
            self._slots.release()

    def _run(self, command: list[str]) -> Iterator[str]:
        environment = {k: v for k in _PASSED_ON if (v := os.environ.get(k))}
        environment["WIRESHARK_CONFIG_DIR"] = self._config.name
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors,
                env=environment, creationflags=flags, **_ordinary_user(),
            )  # fmt: skip
            with self._lock:
                self._running.add(process)
            late = Timer(TIMEOUT, process.kill)
            late.start()
            size, complete = 0, False
            try:
                for line in process.stdout:
                    size += len(line)
                    if size > MAX_OUTPUT:
                        raise WiresharkError("TShark returned more than NetScope can show.")
                    yield line.decode("utf-8", "replace").rstrip("\r\n")
                process.wait()
                complete = True
            finally:
                timed_out = not late.is_alive()
                late.cancel()
                process.kill()
                process.stdout.close()
                process.wait()
                with self._lock:
                    self._running.discard(process)
            if complete and timed_out:
                raise WiresharkError(f"TShark did not finish within {TIMEOUT} seconds.")
            if process.returncode:
                errors.seek(0)
                text = errors.read(4000).decode("utf-8", "replace")
                # Normal while a capture is still being written.
                if "cut short in the middle of a packet" not in text:
                    raise _problem(text, "-Y" in command)


def _ordinary_user() -> dict:
    """Capturing may need root, but nothing that reads packet contents should have it."""
    if "SUDO_UID" in os.environ and getattr(os, "geteuid", lambda: 1)() == 0:
        user, group = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
        return {"user": user, "group": group, "extra_groups": []}
    return {}


def _problem(errors: str, filtered: bool) -> WiresharkError:
    lines = [line.removeprefix("tshark: ").strip() for line in errors.splitlines()]
    message = next((line for line in lines if line), "TShark stopped with an error.")[:300]
    if filtered and not re.search(r"\bfile\b", message):
        return FilterError(f"The filter is not valid: {message}")
    return WiresharkError(message)


# -- reading TShark's output -----------------------------------------------------


def _packet(line: str) -> dict | None:
    values = [value.strip() for value in line.split("\t", len(_COLUMNS) - 1)]
    if len(values) != len(_COLUMNS):
        return None
    row = dict(zip((name for name, _ in _COLUMNS), values, strict=True))
    try:
        number, ts, length = int(row["number"]), float(row["ts"]), int(row["length"])
    except ValueError:
        return None
    transport = next((name for name in ("tcp", "udp") if row[name].isdigit()), "")
    return {
        "number": number, "ts": ts, "source": row["source"], "destination": row["destination"],
        "protocol": row["protocol"], "length": length, "info": row["info"][:500],
        "transport": transport, "stream": int(row[transport]) if transport else None,
    }  # fmt: skip


def parse_layers(text: str) -> list[dict]:
    """PDML, Wireshark's XML form of a packet."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:  # TShark never writes these
        raise WiresharkError("Unexpected output from TShark.")
    # Bytes that XML cannot contain do turn up in names taken from packets.
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "?", text)
    try:
        packet = ElementTree.fromstring(text.encode()).find("packet")
    except ElementTree.ParseError as error:
        raise WiresharkError("TShark's description of this packet is damaged.") from error
    if packet is None:
        return []
    return [_field(p, 0) for p in packet.findall("proto") if p.get("name") != "geninfo"]


def _field(node, depth: int) -> dict:
    children = [c for c in node if c.get("hide") != "yes"] if depth < 20 else []
    return {
        "name": node.get("name", ""),
        "text": (node.get("showname") or node.get("show") or node.get("name", ""))[:1000],
        "pos": int(node.get("pos") or 0),
        "size": int(node.get("size") or 0),
        "fields": [_field(child, depth + 1) for child in children],
    }


def _readable(data: bytes) -> str:
    return "".join(
        chr(b) if 32 <= b < 127 or b in (10, 9) else "" if b == 13 else "·" for b in data
    )


def _tree(lines: list[str]) -> list[dict]:
    pattern = re.compile(r"( *)(\S+)\s+frames:(\d+) bytes:(\d+)")
    return [
        {
            "depth": len(m[1]) // 2,
            "protocol": m[2][:60],
            "packets": int(m[3]),
            "bytes": int(m[4]),
        }
        for line in lines
        if (m := pattern.fullmatch(line.rstrip()))
    ][:200]


def _notes(lines: list[str]) -> list[dict]:
    """Expert information. Messages that differ only in a number are added up."""
    level, notes = "", {}
    for line in lines:
        if match := re.match(r"(Errors|Warns|Notes|Chats) \(\d+\)", line):
            level = {"Errors": "error", "Warns": "warning", "Notes": "note"}.get(match[1], "")
        elif level and (match := re.match(r"\s+(\d+)\s+(\S+)\s+(\S.*?)\s{2,}(\S.*)", line)):
            message = re.sub(r" \(#\d+\)$", "", match[4].strip())[:300]
            key = (level, match[3], message)
            notes[key] = notes.get(key, 0) + int(match[1])
    rows = [
        {"level": level, "protocol": protocol, "message": message, "count": count}
        for (level, protocol, message), count in notes.items()
    ]
    order = ("error", "warning", "note")
    return sorted(rows, key=lambda r: (order.index(r["level"]), -r["count"]))[:100]
