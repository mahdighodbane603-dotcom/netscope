"""Saved packets and the use of TShark. Tests marked `needs_tshark` run the real
program and are skipped where Wireshark is not installed."""

import io
import os
import subprocess
import sys
import time
from threading import Event

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from conftest import wait_for
from netscope import wireshark
from netscope.models import RawFrame
from netscope.packets import CaptureStore, PacketWriter
from netscope.sources.pcap import read_pcap, write_pcap
from netscope.wireshark import FilterError, Wireshark, WiresharkError, check_filter

needs_tshark = pytest.mark.skipif(not Wireshark().tshark, reason="Wireshark is not installed")

A, B = "10.0.0.5", "10.0.0.9"
MAC_A, MAC_B = "02:00:00:00:00:05", "02:00:00:00:00:09"


def frame(ts, layers, back=False):
    src, dst = (MAC_B, MAC_A) if back else (MAC_A, MAC_B)
    raw = bytes(Ether(src=src, dst=dst) / layers)
    return RawFrame(ts, raw, len(raw))


@pytest.fixture
def conversation(tmp_path):
    """A small web request over TCP, and one DNS question."""
    ask, answer = {"sport": 40000, "dport": 80}, {"sport": 80, "dport": 40000}
    to, fro = IP(src=A, dst=B), IP(src=B, dst=A)
    request = b"GET /secret-page HTTP/1.1\r\nHost: printer.test\r\n\r\n"
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    frames = [
        frame(1.0, to / TCP(**ask, flags="S", seq=100)),
        frame(1.1, fro / TCP(**answer, flags="SA", seq=500, ack=101), back=True),
        frame(1.2, to / TCP(**ask, flags="A", seq=101, ack=501)),
        frame(1.3, to / TCP(**ask, flags="PA", seq=101, ack=501) / Raw(request)),
        frame(1.4, fro / TCP(**answer, flags="PA", seq=501, ack=101 + len(request)) / Raw(reply),
              back=True),
        frame(2.0, to / UDP(sport=5000, dport=53) / DNS(rd=1, qd=DNSQR(qname="printer.test"))),
    ]  # fmt: skip
    path = tmp_path / "talk.pcap"
    write_pcap(path, frames)
    return path


class TestStore:
    def test_written_packets_can_be_read_back(self, tmp_path):
        frames = [RawFrame(1.5, b"x" * 60, 90), RawFrame(2.25, b"y" * 10, 10)]
        writer = PacketWriter(tmp_path / "a.pcap")
        writer.write(frames)
        writer.close()
        assert list(read_pcap(tmp_path / "a.pcap")) == frames

    def test_size_limit(self, tmp_path):
        writer = PacketWriter(tmp_path / "a.pcap", limit=300)
        writer.write([RawFrame(1, b"x" * 100, 100)] * 10)
        writer.write([RawFrame(1, b"x" * 100, 100)])  # ignored, not an error
        assert writer.full and writer.count == 2
        assert (tmp_path / "a.pcap").stat().st_size <= 300

    def test_old_and_orphaned_files_are_deleted(self, tmp_path):
        store = CaptureStore(tmp_path / "captures")
        for number in (1, 2, 3):
            store.create(number).close()
        os.utime(store.path(1), (0, time.time() - 25 * 3600))
        assert store.delete_old(24, sessions=[1, 2]) == 2
        assert [bool(store.path(n)) for n in (1, 2, 3)] == [False, True, False]


class TestApi:
    def test_packets_are_not_saved_unless_asked(self, client):
        started = client.post("/api/sessions", json={"mode": "demo"}).json()
        wait_for(client, lambda s: s["packets"] > 1000)
        number = started["session_id"]
        assert client.get(f"/api/sessions/{number}/packet-file").json()["kept"] is False
        assert client.get(f"/api/sessions/{number}/packets").status_code == 404
        assert not (client.app.state.data_dir / "captures").exists()

    def test_saved_on_request_and_deleted_with_the_session(self, client):
        started = client.post("/api/sessions", json={"mode": "demo", "keep_packets": True}).json()
        number = started["session_id"]
        assert wait_for(client, lambda s: s["packets"] > 1000)["packets_kept"]
        file = client.get(f"/api/sessions/{number}/packet-file").json()
        assert file["bytes"] > 10_000
        assert 23 < (file["delete_at"] - time.time()) / 3600 <= 24
        assert client.delete(f"/api/sessions/{number}/packet-file").status_code == 409  # running
        client.post("/api/sessions/current/stop")
        assert client.delete(f"/api/sessions/{number}").status_code == 204
        assert list((client.app.state.data_dir / "captures").iterdir()) == []

    def test_kept_packets_are_there_as_soon_as_the_file_is_read(
        self, client, conversation, monkeypatch
    ):
        """The closer look that follows can take long, and must not hold them back."""
        release = Event()
        monkeypatch.setattr(
            client.app.state.manager, "_save_protocols", lambda *_: release.wait(20)
        )
        try:
            number = self.upload(client, conversation)
            assert client.get(f"/api/sessions/{number}/packet-file").json()["kept"] is True
        finally:
            release.set()

    def test_deleting_only_the_packets(self, client, conversation):
        number = self.upload(client, conversation)
        assert client.delete(f"/api/sessions/{number}/packet-file").status_code == 204
        assert client.get(f"/api/sessions/{number}").json()["packets"] == 6
        assert client.get(f"/api/sessions/{number}/packet-file").json()["kept"] is False

    def test_privacy_mask_never_shows_contents(self, client, conversation):
        number = self.upload(client, conversation)
        for path in ("packets", "packets/1", "conversations/tcp/0"):
            answer = client.get(f"/api/sessions/{number}/{path}", params={"privacy": True})
            assert answer.status_code == 409

    @needs_tshark
    def test_through_the_api(self, client, conversation):
        number = self.upload(client, conversation)
        base = f"/api/sessions/{number}"
        page = client.get(f"{base}/packets", params={"filter": "http"}).json()
        assert [p["number"] for p in page["items"]] == [4, 5]
        assert client.get(f"{base}/packets", params={"filter": "tcp.port =="}).status_code == 422
        assert client.get(f"{base}/packets/4").json()["layers"][-1]["name"] == "http"
        assert client.get(f"{base}/packets/99").status_code == 409
        talk = client.get(f"{base}/conversations/tcp/0").json()
        assert "GET /secret-page" in talk["parts"][0]["text"]
        assert client.get("/api/system").json()["tshark"].count(".") >= 1

    @needs_tshark
    def test_protocol_overview_outlives_the_packets(self, client, conversation):
        number = self.upload(client, conversation, keep=False)
        wait_for(client, lambda _: client.get(f"/api/sessions/{number}/protocols").json()["tree"])
        details = client.get(f"/api/sessions/{number}/protocols").json()
        assert {"http", "dns"} <= {row["protocol"] for row in details["tree"]}
        assert client.get(f"/api/sessions/{number}/packet-file").json()["kept"] is False
        assert "secret-page" not in str(details)

    def test_works_without_wireshark(self, client, conversation, monkeypatch):
        monkeypatch.setattr(wireshark, "find_program", lambda _: None)
        client.app.state.wireshark.look_again()
        number = self.upload(client, conversation)
        assert client.get("/api/system").json()["tshark"] == ""
        assert client.get(f"/api/sessions/{number}/protocols").json()["available"] is False
        answer = client.get(f"/api/sessions/{number}/packets")
        assert answer.status_code == 409 and "not installed" in answer.json()["detail"]

    def upload(self, client, path, keep=True):
        started = client.post(
            "/api/sessions/pcap",
            params={"name": "talk", "keep_packets": keep},
            content=path.read_bytes(),
        ).json()
        wait_for(client, lambda s: s["status"] == "finished")
        if keep:
            wait_for(client, lambda s: s["packets_kept"])
        return started["session_id"]


class TestArguments:
    """Filters come from the user: they must stay one plain argument."""

    @pytest.fixture
    def started(self, monkeypatch, tmp_path):
        program = tmp_path / "tshark"
        program.write_bytes(b"")
        monkeypatch.setattr(wireshark, "find_program", lambda _: program)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "secret")
        monkeypatch.setenv("SSLKEYLOGFILE", "keys.txt")
        calls = []

        class Process:
            returncode = 0

            def __init__(self, command, **options):
                calls.append((command, options))
                self.stdout = io.BytesIO()

            def wait(self):
                return 0

            def kill(self):
                pass

        monkeypatch.setattr(subprocess, "Popen", Process)
        return calls

    @pytest.mark.parametrize(
        "text", ["-w stolen.txt", "tcp & calc.exe", '" -X lua_script:evil.lua', "$(reboot)", "`x`"]
    )
    def test_a_filter_stays_one_argument(self, started, tmp_path, text):
        Wireshark().packets(tmp_path / "x.pcap", text, 0, 10)
        command, options = started[0]
        assert command[command.index("-Y") + 1] == text
        assert command.count(text) == 1
        assert not options.get("shell")

    def test_environment_is_reduced(self, started, tmp_path):
        Wireshark().protocols(tmp_path / "x.pcap")
        environment = started[0][1]["env"]
        assert not {"ANTHROPIC_API_KEY", "SSLKEYLOGFILE"} & set(environment)
        assert "netscope-tshark" in environment["WIRESHARK_CONFIG_DIR"]

    @pytest.mark.parametrize("text", ["a\nb", "a\x00b", "x" * 501])
    def test_impossible_filters(self, text):
        with pytest.raises(FilterError):
            check_filter(text)

    def test_programs_in_the_current_folder_are_ignored(self, tmp_path, monkeypatch):
        for name in ("tshark", "tshark.exe"):
            (tmp_path / name).write_bytes(b"")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PATH", os.pathsep.join(["", "."]))
        for name in ("NETSCOPE_WIRESHARK", "ProgramFiles", "ProgramFiles(x86)"):
            monkeypatch.delenv(name, raising=False)
        found = wireshark.find_program("tshark")
        assert found is None or found.parent != tmp_path

    @pytest.mark.skipif(sys.platform != "win32", reason="only Windows has a registry")
    def test_another_folder_chosen_in_the_installer(self, tmp_path, monkeypatch):
        import winreg

        for name in ("NETSCOPE_WIRESHARK", "ProgramFiles", "ProgramFiles(x86)", "PATH"):
            monkeypatch.delenv(name, raising=False)
        (tmp_path / "tshark.exe").touch()
        asked = []

        def look(root, key):
            asked.append((root, key))
            return str(tmp_path / "Wireshark.exe")

        monkeypatch.setattr(winreg, "QueryValue", look)
        assert wireshark.find_program("tshark") == tmp_path / "tshark.exe"
        # Everyone can write to the other part of the registry, so it is not asked.
        assert asked == [(winreg.HKEY_LOCAL_MACHINE, wireshark._APP_PATH)]

        def missing(root, key):
            raise FileNotFoundError

        monkeypatch.setattr(winreg, "QueryValue", missing)
        assert wireshark.find_program("tshark") is None

    def test_forged_description_is_refused(self):
        with pytest.raises(WiresharkError):
            wireshark.parse_layers('<!DOCTYPE x [<!ENTITY a "b">]><pdml/>')


@needs_tshark
class TestRealTshark:
    @pytest.fixture
    def tool(self):
        tool = Wireshark()
        yield tool
        tool.close()

    def test_list_and_paging(self, tool, conversation):
        first, more = tool.packets(conversation, "", 0, 4)
        rest, end = tool.packets(conversation, "", 4, 4)
        assert ([p["number"] for p in first + rest], more, end) == ([1, 2, 3, 4, 5, 6], True, False)
        packet = first[0]
        assert (packet["source"], packet["destination"]) == (A, B)
        assert (packet["ts"], packet["transport"], packet["stream"]) == (1.0, "tcp", 0)

    def test_layers_and_bytes(self, tool, conversation):
        details = tool.packet(conversation, 4)
        names = [layer["name"] for layer in details["layers"]]
        assert names == ["frame", "eth", "ip", "tcp", "http"]
        http = details["layers"][-1]
        content = bytes.fromhex(details["bytes"])[http["pos"] : http["pos"] + http["size"]]
        assert content.startswith(b"GET /secret-page")

    def test_conversation(self, tool, conversation):
        talk = tool.conversation(conversation, "tcp", 0)
        assert (talk["client"], talk["server"]) == (f"{A}:40000", f"{B}:80")
        assert [part["side"] for part in talk["parts"]] == [0, 1]
        assert talk["parts"][1]["text"].endswith("hello")

    @pytest.mark.parametrize("text", ["nonsense(", "tcp.port == ", "-r other.pcap"])
    def test_wrong_filters_are_explained(self, tool, conversation, text):
        with pytest.raises(FilterError, match="filter"):
            tool.packets(conversation, text, 0, 5)

    def test_pcapng(self, tool, tmp_path, conversation):
        editcap = tool.tshark.with_name(tool.tshark.name.replace("tshark", "editcap"))
        if not editcap.exists():
            pytest.skip("editcap is not installed")
        target = tmp_path / "talk.pcapng"
        subprocess.run([editcap, "-F", "pcapng", conversation, target], check=True)
        assert len(tool.packets(target, "", 0, 50)[0]) == 6
        assert len(list(read_pcap(target))) == 6

    def test_damaged_file(self, tool, tmp_path):
        path = tmp_path / "bad.pcap"
        path.write_bytes(b"not a capture at all")
        with pytest.raises(WiresharkError):
            tool.packets(path, "", 0, 5)

    def test_file_that_ends_inside_a_packet(self, tool, conversation):
        conversation.write_bytes(conversation.read_bytes()[:-20])
        assert len(tool.packets(conversation, "", 0, 50)[0]) == 5
        assert tool.protocols(conversation)["tree"]

    def test_no_process_is_left_behind(self, tool, conversation):
        tool.packets(conversation, "", 0, 1)
        assert tool._running == set()

    def test_time_limit(self, tool, conversation, monkeypatch):
        monkeypatch.setattr(wireshark, "TIMEOUT", 0.001)
        with pytest.raises(WiresharkError, match="did not finish"):
            tool.packets(conversation, "", 0, 100)
