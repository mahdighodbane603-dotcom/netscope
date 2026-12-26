"""Drives the dashboard in the installed Chrome or Edge: `pytest -m e2e`."""

import contextlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request

import pytest

pytestmark = pytest.mark.e2e

VIEWS = (
    "overview", "alerts", "devices", "connections", "map", "dns", "encryption", "packets",
    "assistant", "history", "compare", "rules", "settings", "start",
)  # fmt: skip
TITLES = {
    "start": "New session", "dns": "DNS", "map": "World map", "rules": "Alert rules",
    "compare": "Compare sessions",
}  # fmt: skip
LAPTOP = "device//8c:c6:81:00:00:11"


def wait_for_port(port):
    for _ in range(100):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    pytest.fail("The server did not start")


_worker = int(os.environ.get("PYTEST_XDIST_WORKER", "gw0").removeprefix("gw"))
_ports = iter(range(20_000 + _worker * 200, 20_200 + _worker * 200))


def free_port():
    """Each test process has its own range. Asking the system for any free port is not
    enough, because another program can get the same one before the server uses it."""
    for port in _ports:
        with socket.socket() as s, contextlib.suppress(OSError):
            s.bind(("127.0.0.1", port))
            return port
    pytest.fail("No free port")


def wait_for_story(link):
    """A slow computer needs a while for the ten minutes that the demo starts with."""
    address, _, token = link.partition("/#token=")
    question = urllib.request.Request(
        f"{address}/api/state", headers={"Authorization": f"Bearer {token}"}
    )
    for _ in range(600):
        with urllib.request.urlopen(question, timeout=10) as answer:
            if any(a["title"] == "Unusual traffic spike" for a in json.load(answer)["alerts"]):
                return
        time.sleep(0.1)
    pytest.fail("The demo did not get to its last event")


def serve(data_dir, *options):
    """Starts the real program, exactly as a user would, and yields its link."""
    port = free_port()
    command = [
        sys.executable, "-m", "netscope", *options, "--no-browser", "--port", str(port),
        "--data-dir", str(data_dir),
    ]  # fmt: skip
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        for line in process.stdout:
            if match := re.search(r"http://\S+", line):
                wait_for_port(port)
                if "--demo" in options:
                    wait_for_story(match[0])
                yield match[0]
                break
    finally:
        process.terminate()
        process.wait(10)


@pytest.fixture(scope="module")
def link(tmp_path_factory):
    yield from serve(tmp_path_factory.mktemp("data"), "--demo")


@pytest.fixture(scope="module")
def has_tshark():
    from netscope.wireshark import Wireshark

    if not Wireshark().tshark:
        pytest.skip("Wireshark is not installed")


@pytest.fixture(scope="module")
def empty_link(tmp_path_factory):
    yield from serve(tmp_path_factory.mktemp("empty"))


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import Error, sync_playwright

    with sync_playwright() as p:
        for channel in ("chrome", "msedge"):
            try:
                browser = p.chromium.launch(channel=channel)
                break
            except Error:
                continue
        else:
            pytest.skip("Neither Chrome nor Edge is installed")
        yield browser
        browser.close()


def watched(browser, address, **options):
    """A page that fails the test when the app itself reports an error."""
    context = browser.new_context(viewport={"width": 1366, "height": 900}, **options)
    page = context.new_page()
    problems = []
    page.on("pageerror", lambda e: problems.append(str(e)))
    # Ad blockers and antivirus programs inject scripts of their own; ignore those.
    own = address.split("#")[0]
    page.on(
        "console",
        lambda m: (
            m.type == "error"
            and m.location["url"].startswith(own)
            and "status of 422" not in m.text  # a wrong filter is an ordinary answer
            and problems.append(m.text)
        ),
    )
    page.goto(address)
    yield page
    assert problems == []
    context.close()


@pytest.fixture
def page(browser, link):
    for page in watched(browser, link):
        page.wait_for_selector(".alert, .mini a", timeout=20_000)
        yield page


@pytest.fixture
def empty_page(browser, empty_link):
    for page in watched(browser, empty_link):
        page.get_by_role("heading", name="See what your network is doing").wait_for()
        yield page


def open_view(page, name):
    page.evaluate("name => location.hash = `#/${name}`", name)
    if name.startswith("device/"):
        page.locator(".facts dd").first.wait_for()
        return
    label = TITLES.get(name, name.capitalize())
    page.wait_for_function("title => document.title.startsWith(title)", arg=label)


def test_token_leaves_the_address_bar(page):
    assert "token" not in page.url


def test_without_the_link_the_dashboard_stays_locked(browser, link):
    context = browser.new_context()
    page = context.new_page()
    page.goto(link.split("#")[0])
    page.get_by_role("heading", name="Open NetScope with its start link").wait_for()
    page.goto(link.split("#")[0] + "#token=wrong")
    page.reload()
    page.get_by_role("heading", name="Open NetScope with its start link").wait_for()
    context.close()


@pytest.mark.parametrize("width", [320, 360, 768, 900, 1366, 1920, 2560, 3840])
def test_every_view_fits_and_uses_the_screen(page, width):
    page.set_viewport_size({"width": width, "height": 900})
    for name in (*VIEWS, LAPTOP):
        open_view(page, name)
        page.wait_for_timeout(250)
        overflow = page.evaluate("document.documentElement.scrollWidth - innerWidth")
        assert overflow <= 0, f"{name} is {overflow}px too wide at {width}px"
        cut = page.evaluate("""() => [...document.querySelectorAll('.top *, .head *')]
            .filter((e) => e.clientWidth > 1 && getComputedStyle(e).overflow !== 'visible'
                && !e.closest('select, .visually-hidden') && e.scrollWidth > e.clientWidth + 1)
            .map((e) => e.outerHTML.slice(0, 80))""")
        assert cut == [], f"cut off on {name} at {width}px"
        if name != "start":  # the guide is centred on purpose
            right = page.evaluate(
                "Math.max(...[...document.querySelectorAll('main .panel, main .figures')]"
                ".map((e) => e.getBoundingClientRect().right))"
            )
            assert width - right < 60, f"{name} leaves {width - right}px empty at {width}px"


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("width", [390, 1366])
@pytest.mark.parametrize("filled", [True, False])
def test_accessibility_rules(browser, request, theme, width, filled):
    from axe_playwright_python.sync_playwright import Axe

    address = request.getfixturevalue("link" if filled else "empty_link")
    for page in watched(browser, address, color_scheme=theme):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_selector("main h1")
        # Without a session the guide takes the place of the overview.
        for name in (*VIEWS, LAPTOP) if filled else VIEWS[1:]:
            open_view(page, name)
            page.wait_for_timeout(300)
            if name == "alerts" and filled:
                page.locator(".alert summary").first.click()
            found = Axe().run(page).response["violations"]
            summary = [(v["id"], [n["target"] for n in v["nodes"]][:3]) for v in found]
            assert summary == [], name


def test_quick_search(browser, link):
    from axe_playwright_python.sync_playwright import Axe

    for page in watched(browser, link):
        page.wait_for_selector(".mini a", timeout=20_000)
        page.keyboard.press("Control+k")
        search = page.get_by_role("combobox", name="Search")
        search.fill("thermostat")
        page.get_by_role("option", name=re.compile("hallway-thermostat")).first.wait_for()
        assert Axe().run(page).response["violations"] == []
        search.press("Enter")
        page.get_by_role("heading", name="hallway-thermostat", exact=True).wait_for()
        # Something typed can be looked up in the stored data as well.
        page.keyboard.press("/")
        search.fill("weather")
        search.press("ArrowUp")
        assert "DNS lookups with" in page.locator("[aria-selected=true]").inner_text()
        search.press("Enter")
        page.get_by_role("heading", name="DNS").wait_for()
        rows = page.locator("main table").last.locator("tbody tr")
        page.wait_for_function(
            "document.querySelector('main input[type=search]').value === 'weather'"
        )
        page.wait_for_function(
            "[...[...document.querySelectorAll('main tbody')].at(-1).rows]"
            ".every((row) => row.textContent.includes('weather'))"
        )
        assert rows.count() >= 1
        # What was searched for may be private, so the mask removes it from the address.
        page.get_by_role("button", name="Privacy mask").click()
        page.wait_for_function("location.hash === '#/dns'")
        page.get_by_role("heading", name="DNS").wait_for()  # the masked data has arrived
        page.keyboard.press("Control+k")
        search.fill("nothing-like-this <b>")
        assert page.locator("#found li").count() == 2  # only the two searches in stored data
        page.keyboard.press("Escape")
        page.get_by_role("dialog").wait_for(state="hidden")


def test_alerts_by_severity_and_devices_by_name(page):
    open_view(page, "alerts")
    everything = page.locator(".alert").count()
    page.get_by_role("button", name=re.compile("^Critical")).click()
    page.wait_for_function("document.querySelectorAll('.alert').length === 1")
    assert everything > 1
    page.locator(".alert summary").click()
    page.locator(".related").get_by_role("link", name="home-router").click()
    page.get_by_role("heading", name="home-router", exact=True).wait_for()
    page.get_by_role("navigation", name="Breadcrumb").get_by_role("link", name="Devices").click()
    page.get_by_label("Search devices").fill("raspberry")
    page.wait_for_function("document.querySelectorAll('main tbody tr').length === 1")
    page.get_by_role("link", name="garden-pi").wait_for()
    page.get_by_label("Search devices").fill("no such device")
    page.get_by_role("button", name="Clear the search").click()
    page.wait_for_function("document.querySelectorAll('main tbody tr').length > 5")


def test_empty_pages_explain_themselves(empty_page):
    page = empty_page
    for name in (
        "alerts", "devices", "connections", "map", "dns", "encryption", "packets", "assistant",
        "history", "compare",
    ):  # fmt: skip
        open_view(page, name)
        reason = page.locator(".empty")
        reason.first.wait_for()
        assert reason.count() == 1, name
        assert len(reason.locator("p").inner_text()) > 30
        assert reason.locator(".button").count() >= 1, name
    page.get_by_role("link", name="Start a session").click()
    page.get_by_role("heading", name="1. Choose a network adapter").wait_for()


def test_guide_recommends_and_explains(empty_page):
    page = empty_page
    adapters = [
        {"id": "a", "name": "Wi-Fi card", "recommended": True, "kind": "wifi",
         "connected": True, "ip": "10.0.0.5", "bytes_total": 0},
        {"id": "b", "name": "Virtual card", "recommended": False, "kind": "virtual",
         "connected": True, "ip": "10.9.0.5", "bytes_total": 0},
    ]  # fmt: skip

    def answer(route):
        adapters[0]["bytes_total"] += 125_000
        route.fulfill(json=adapters)

    page.route("**/api/interfaces*", answer)
    page.route("**/api/discovery*", lambda r: r.fulfill(json={"network": "10.0.0.0/24"}))
    page.reload()
    assert page.get_by_role("radio", name=re.compile("Wi-Fi card")).is_checked()
    page.get_by_text("Recommended").wait_for()
    page.locator(".adapter output", has_text="bit/s").first.wait_for()
    page.get_by_text("one ping to each address in 10.0.0.0/24").wait_for()
    page.get_by_text("Show one more adapter").click()
    page.get_by_role("radio", name=re.compile("Virtual card")).check()
    # Nothing is scanned before the question is answered.
    sent = []
    page.on("request", lambda r: r.method == "POST" and sent.append(r.url))
    page.get_by_role("button", name="Find devices").click()
    page.get_by_role("heading", name="Look for devices?").wait_for()
    page.get_by_role("button", name="Cancel").click()
    assert sent == []


def test_failed_adapters_can_be_retried(empty_page):
    page = empty_page
    page.route("**/api/interfaces*", lambda r: r.fulfill(status=200, body="not JSON"))
    open_view(page, "history")
    open_view(page, "start")
    page.get_by_text("The adapters could not be read").wait_for()
    page.unroute("**/api/interfaces*")
    page.get_by_role("button", name="Try again").click()
    page.locator(".adapter, .empty").first.wait_for()


def test_keyboard_alone(page):
    page.keyboard.press("Tab")
    assert page.evaluate("document.activeElement.textContent") == "Skip to content"
    page.locator('nav a[data-page="alerts"]').focus()
    page.keyboard.press("Enter")
    page.locator("#main:focus").wait_for()  # focus follows the page
    assert page.locator("#announcer").inner_text() == "Alerts"
    page.locator(".alert summary").first.focus()
    page.keyboard.press("Enter")
    assert page.locator(".alert[open]").count() == 1


def test_menu_on_a_phone(page):
    page.set_viewport_size({"width": 390, "height": 844})
    page.get_by_role("button", name="Menu").click()
    page.locator('nav a[data-page="history"]').click()
    page.get_by_role("heading", name="History").wait_for()
    page.locator('nav a[data-page="history"]').wait_for(state="hidden")


def test_bandwidth_chart_is_drawn_and_readable(page):
    open_view(page, "overview")
    # Three lines, one filled area, and a grid with labelled steps.
    assert page.locator(".chart svg > path").count() == 4
    assert page.locator(".chart svg > line").count() == 5
    assert "bit/s" in page.locator(".chart svg").text_content()
    page.locator(".chart .marker").nth(4).wait_for()
    page.locator(".chart").focus()
    page.keyboard.press("ArrowLeft")
    assert "Download" in page.locator(".tip").inner_text()


def test_alert_details_stay_open_while_data_arrives(page):
    open_view(page, "alerts")
    alert = page.locator(".alert.critical").first
    alert.locator("summary").click()
    page.wait_for_timeout(2500)
    assert alert.get_by_text("Harmless explanations").is_visible()
    alert.get_by_role("button", name="Mark as reviewed").click()
    alert.get_by_role("button", name="Reviewed", exact=True).wait_for()


def test_rename_device(page):
    open_view(page, "devices")
    page.get_by_role("button", name="Rename family-nas").click()
    page.get_by_role("textbox", name=re.compile("family-nas")).fill("<b>Backup box</b>")
    page.get_by_role("button", name="Save name").click()
    page.get_by_text("<b>Backup box</b>").first.wait_for()  # shown as text, not as markup


def test_connection_search_reads_the_database(page):
    open_view(page, "connections")
    page.locator("tbody tr").first.wait_for(timeout=10_000)
    page.get_by_role("searchbox").fill("SMB")
    page.locator("tbody tr", has_not_text="SMB").first.wait_for(state="detached")
    assert page.locator("tbody tr").count() >= 1


def test_privacy_mask_hides_everything(page):
    for name in VIEWS:
        open_view(page, name)
        mask = page.get_by_role("button", name="Privacy mask", exact=True)
        if mask.get_attribute("aria-pressed") != "true":
            mask.click()
        page.wait_for_timeout(1500)
        text = page.inner_text("body").replace(".env.example", "")
        assert len(text) > 200
        assert not re.search(r"\d+\.\d+\.\d+\.\d+|([0-9a-f]{2}:){5}|\.example|alex-", text), name


def test_dark_mode_is_remembered(page):
    before = page.evaluate("document.documentElement.dataset.theme")
    page.get_by_role("button", name=re.compile("(Dark|Light) colours")).click()
    page.reload()
    assert page.evaluate("document.documentElement.dataset.theme") != before


@pytest.fixture
def changing_page(browser, tmp_path_factory):
    """For tests that end the demo. The others share a server and need it running."""
    for link in serve(tmp_path_factory.mktemp("changing"), "--demo"):
        for page in watched(browser, link):
            page.wait_for_selector(".alert, .mini a", timeout=20_000)
            yield page


def test_stored_session_and_new_pcap_session(changing_page, tmp_path):
    page = changing_page
    from netscope.__main__ import _export_demo

    _export_demo(tmp_path / "sample.pcap")
    page.get_by_role("link", name="New session").click()
    page.locator("#pcap-file").set_input_files(tmp_path / "sample.pcap")
    page.get_by_text("Capture file, finished").wait_for(timeout=30_000)
    page.get_by_role("heading", name="1 critical alert to review").wait_for()
    open_view(page, "history")
    page.locator("main").get_by_role("link", name="Synthetic home network").first.click()
    page.get_by_role("heading", name=re.compile(r"^\d+ alerts$")).wait_for()
    assert page.locator(".alert").count() >= 5
    page.get_by_role("searchbox", name="Search name or client").fill("data-relay")
    page.locator('td[data-label="Name"]', has_text="data-relay.example").first.wait_for()
    page.locator(".health").wait_for()
    open_view(page, "compare")
    page.get_by_text("invented traffic").wait_for()
    page.get_by_role("heading", name="Totals").wait_for()
    assert page.locator("tr", has_text="Names looked up").count() == 1
    page.get_by_label("Earlier").select_option(index=0)
    page.wait_for_function("() => location.hash.startsWith('#/compare/')")
    page.locator("td", has_text="same").first.wait_for()


def test_look_inside_packets(empty_page, tmp_path, has_tshark):
    from test_packets import conversation

    page = empty_page
    path = conversation.__wrapped__(tmp_path)
    page.locator("#keep-file").check()
    page.locator("#pcap-file").set_input_files(path)
    page.get_by_text("Capture file, finished").wait_for(timeout=20_000)
    open_view(page, "connections")
    page.get_by_role("link", name="Packets between 10.0.0.5 and 10.0.0.9").first.click()
    page.get_by_role("button", name="Packet 4").wait_for()
    assert "tcp.port == 80" in page.locator("#display-filter").input_value()
    page.get_by_role("button", name="Packet 4").press("Enter")
    page.locator(".layers summary", has_text="Hypertext Transfer Protocol").click()
    assert page.locator(".bytes .on").count() > 20
    page.get_by_role("button", name="Follow conversation").click()
    page.locator(".talk", has_text="GET /secret-page").wait_for()
    assert page.locator(".talk pre").count() == 2
    page.keyboard.press("Escape")
    page.locator("#display-filter").fill("nonsense(")
    page.keyboard.press("Enter")
    page.get_by_text("The filter is not valid").wait_for()
    page.get_by_role("button", name="DNS", exact=True).click()
    page.get_by_role("button", name="Packet 6").wait_for()
    page.locator(".packets tbody tr").nth(1).wait_for(state="detached")
    assert page.locator(".packets tbody tr").count() == 1
    # A changed filter is not a new page: updates from the server must not rebuild it.
    page.evaluate("document.querySelector('.packets').dataset.same = 'yes'")
    page.get_by_role("button", name="Packet 6").focus()
    page.evaluate("dispatchEvent(new HashChangeEvent('hashchange'))")
    page.wait_for_timeout(1500)
    assert page.locator(".packets[data-same]").count() == 1
    assert page.evaluate("document.activeElement.getAttribute('aria-label')") == "Packet 6"
    page.get_by_role("button", name="Delete them now").click()
    page.get_by_role("button", name="Delete packets").click()
    page.get_by_text("were not saved").wait_for()
    page.get_by_role("heading", name="Protocol layers").wait_for()


@pytest.fixture(scope="module")
def own_link(tmp_path_factory):
    yield from serve(tmp_path_factory.mktemp("own"), "--demo")


class TestJudging:
    """What people decide about alerts and devices, on a server of its own."""

    @pytest.fixture
    def page(self, browser, own_link):
        for page in watched(browser, own_link):
            page.wait_for_selector(".mini a", timeout=20_000)
            yield page

    def test_score_explains_itself_and_follows_decisions(self, page):
        page.locator(".reasons a", has_text="critical").wait_for()
        score, points = page.evaluate(  # both at once, because the demo goes on
            "[document.querySelector('.score strong').textContent, "
            "[...document.querySelectorAll('.reasons li:not(.fine) b')].map((b) => b.textContent)]"
        )
        assert int(score) == 100 - sum(int(text[1:]) for text in points)
        page.locator(".reasons a", has_text="critical").click()
        alert = page.locator(".alert.critical").first
        alert.locator("summary").click()
        alert.get_by_role("button", name="False alarm").click()
        alert.locator(".tag", has_text="False alarm").wait_for()
        open_view(page, "overview")
        page.locator(".reasons a").first.wait_for()
        page.locator(".reasons a", has_text="critical").wait_for(state="detached")
        open_view(page, "rules")
        page.get_by_text("Two devices claim").wait_for()
        page.get_by_role("button", name=re.compile("Report again: Two devices")).click()
        page.get_by_text("Nothing is muted").wait_for()

    def test_mute_for_a_while(self, page):
        badge = page.locator('nav a[data-page="alerts"] b')
        before = int(badge.inner_text())
        open_view(page, "alerts")
        alert = page.locator(".alert", has_text="Unusual traffic spike").first
        alert.locator("summary").click()
        alert.get_by_role("button", name="Mute").click()
        page.get_by_label("Every alert of this kind").check()
        page.get_by_label("1 week").check()
        page.get_by_role("button", name="Mute", exact=True).click()
        alert.locator(".tag", has_text="Muted").wait_for()
        assert int(badge.inner_text()) == before - 1
        page.get_by_label("Show").select_option("muted")
        assert page.locator(".alert").count() >= 1
        open_view(page, "rules")
        page.get_by_text("Every alert of the kind “Traffic spike”, in the demo").wait_for()

    def test_own_rule_raises_an_alert(self, page):
        open_view(page, "rules")
        page.get_by_role("button", name="Add a rule").first.click()
        page.get_by_label("Name").fill("Laptop <b>surfs</b>")
        page.get_by_label("Tell me when").select_option("port")
        page.get_by_label("Port", exact=True).fill("99999")
        page.get_by_role("button", name="Save rule").click()
        page.locator("dialog .problem", has_text=re.compile("port", re.I)).wait_for()
        page.get_by_label("Port", exact=True).fill("443")
        page.get_by_label("Device").select_option(label="alex-laptop")
        page.get_by_role("button", name="Save rule").click()
        page.locator("td", has_text="Contact with port 443").wait_for()
        open_view(page, "alerts")
        page.locator(".alert", has_text="Laptop <b>surfs</b>").first.wait_for(timeout=20_000)
        open_view(page, "rules")
        page.get_by_role("button", name=re.compile("^Delete Laptop")).click()
        page.get_by_role("button", name="Delete rule").click()
        page.get_by_text("No rules of your own yet").wait_for()

    def test_device_profile(self, page):
        open_view(page, "devices")
        page.get_by_role("button", name="Trust hallway-thermostat").click()
        page.locator(".trust.good").wait_for()
        page.get_by_role("link", name="hallway-thermostat").click()
        page.get_by_role("heading", name="hallway-thermostat", exact=True).wait_for()
        assert page.get_by_role("button", name="Trusted").get_attribute("aria-pressed") == "true"
        page.get_by_text("Invented for the demo").wait_for()
        assert page.locator(".heat i").count() == 14 * 24
        assert page.get_by_text(re.compile("^Learned from .* of activity")).is_visible()
        assert page.locator(".alert", has_text="does something new: SSH").count() == 1
        assert page.locator("tr", has_text="SSH").locator(".tag.warn").first.is_visible()
        # The address of this page would give the device away.
        page.get_by_role("button", name="Privacy mask").click()
        page.get_by_role("heading", name="Devices").wait_for()
        assert "18:b4" not in page.url

    def test_notifications_only_when_wanted(self, page):
        page.add_init_script("""
            window.told = [];
            window.Notification = class {
                static permission = "granted";
                static requestPermission = async () => "granted";
                constructor(title, options) { window.told.push([title, options.body]); }
                close() {}
            };""")
        page.reload()
        open_view(page, "rules")
        page.get_by_role("button", name="Send a test").click()
        page.get_by_text("Choose a level first").wait_for()
        assert page.evaluate("told") == []
        page.get_by_label("Tell me about").select_option("medium")
        page.get_by_role("button", name="Send a test").click()
        assert page.evaluate("told[0][0]") == "Test from NetScope"
        rule = {"name": "Told", "kind": "port", "value": "443", "device": "", "severity": "high",
                "from_hour": None, "to_hour": None, "enabled": True}  # fmt: skip
        page.evaluate(
            """async (rule) => {
            const { request } = await import("/js/api.js");
            await request("POST", "/rules", { json: rule });
        }""",
            rule,
        )
        # Several new alerts at once are summed up, with their titles in the text.
        page.wait_for_function(
            "() => told.slice(1).some((shown) => shown.join(' ').includes('Told'))", timeout=20_000
        )


def test_a_missing_map_can_be_asked_for_again(page):
    page.route("**/data/world.json", lambda r: r.fulfill(status=200, body="not JSON"))
    open_view(page, "map")
    page.get_by_text("This could not be loaded").wait_for()
    page.unroute("**/data/world.json")
    page.get_by_role("button", name="Try again").click()
    page.locator(".land path").first.wait_for(state="attached")


def test_map_and_encryption(page):
    open_view(page, "map")
    page.locator(".land path").first.wait_for(state="attached")
    assert page.locator(".land path").count() > 150
    page.get_by_text("The places are invented").wait_for()
    page.get_by_role("button", name="Brazil").click()
    page.get_by_role("heading", name="Addresses in Brazil").wait_for()
    assert page.locator(".dot.on").count() == 1
    open_view(page, "encryption")
    page.get_by_text("TLS 1.0, outdated").wait_for()
    page.get_by_role("searchbox").fill("nasvendor")
    page.locator("tbody tr", has_not_text="nasvendor").locator("nth=3").wait_for(state="detached")
    page.locator(".tag.warn", has_text="TLS 1.0").wait_for()


def test_exports_are_downloaded(page, tmp_path):
    for label, name, start in (
        ("PDF report", "report.pdf", b"%PDF"),
        ("JSON", "export.json", b"{"),
        ("CSV, connections", "connections.csv", b"\xef\xbb\xbf"),
    ):
        page.get_by_role("button", name="Export").click()
        with page.expect_download() as download:
            page.locator(".export", has_text=label).click()
        path = tmp_path / name
        download.value.save_as(path)
        assert download.value.suggested_filename.endswith(name)
        assert path.read_bytes().startswith(start)
        page.keyboard.press("Escape")


def test_the_assistant_page_is_never_blank(page):
    """Looking for a model can take seconds, and it can fail."""
    waiting = []
    page.route("**/api/assistant", waiting.append)
    open_view(page, "assistant")
    page.locator("main .panel .loading").wait_for()
    page.wait_for_timeout(200)
    waiting.pop().fulfill(status=422, json={"detail": "Broken on purpose."})
    page.get_by_text("The assistant could not be checked").wait_for()
    page.unroute("**/api/assistant")
    page.get_by_role("button", name="Try again").click()
    page.get_by_text("The assistant could not be checked").wait_for(state="hidden")


class TestAssistant:
    """The page with a scripted model instead of a real one."""

    @pytest.fixture
    def assistant(self, browser, tmp_path):
        import threading

        import uvicorn

        from netscope.agents.models import Reply, ToolCall
        from netscope.api import create_app
        from test_agents import MockModel

        app = create_app(tmp_path, "test-token", tmp_path / ".env")
        model = MockModel(
            Reply("", [ToolCall("1", "top_traffic", {"group_by": "device"})], {}),
            Reply("## Busiest\n- **family-nas** sent the most [1]\n- <img src=x onerror=alert(1)>"),
        )
        app.state.agents._connect = lambda _: model
        app.state.manager.start_demo()
        port = free_port()
        server = uvicorn.Server(
            uvicorn.Config(
                app,
                port=port,
                log_level="error",
                loop="asyncio:SelectorEventLoop",
                timeout_graceful_shutdown=2,
            )
        )
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        wait_for_port(port)
        context = browser.new_context(viewport={"width": 1366, "height": 900})
        page = context.new_page()
        page.goto(f"http://127.0.0.1:{port}/#token=test-token")
        page.wait_for_selector(".mini a", timeout=20_000)
        yield page, model
        context.close()
        server.should_exit = True
        thread.join(10)

    def ask(self, page):
        open_view(page, "assistant")
        page.get_by_role("textbox", name="Question").fill("Who is busiest?")
        page.get_by_role("button", name="Ask", exact=True).click()

    def test_answer_with_its_data(self, assistant):
        page, _ = assistant
        self.ask(page)
        page.get_by_role("heading", name="Busiest", exact=True).wait_for()
        assert page.locator(".answer strong").inner_text() == "family-nas"
        assert page.locator(".answer img").count() == 0  # markup stays text
        page.get_by_text("How it worked").click()
        page.get_by_role("button", name="Show data 1").click()
        assert page.locator("details[data-number='1'] tbody tr").count() > 3
        # The privacy mask hides an answer that contains real names.
        page.get_by_role("button", name="Privacy mask").click()
        page.get_by_role("heading", name="Assistant").wait_for()
        page.wait_for_timeout(1000)
        assert page.locator(".run").count() == 0

    def test_question_about_an_earlier_session(self, assistant):
        page, model = assistant
        page.get_by_role("button", name="Stop").click()
        page.get_by_role("button", name="Stop").wait_for(state="hidden")
        page.evaluate("location.hash = '#/history/1'")
        page.get_by_role("link", name="Ask the assistant").click()
        page.get_by_text("About an earlier session").wait_for()
        assert page.locator("#device option").count() > 5
        page.get_by_role("textbox", name="Question").fill("Who was busiest?")
        page.get_by_role("button", name="Ask", exact=True).click()
        page.get_by_role("heading", name="Busiest", exact=True).wait_for()
        assert "The session on screen has ended" in str(model.requests[0])
        page.get_by_role("link", name="Back to the session").click()
        page.get_by_role("link", name="Ask the assistant").wait_for()
        page.evaluate("location.hash = '#/assistant/99'")
        page.get_by_text("This session could not be loaded").wait_for()

    def test_cloud_text_is_shown_before_it_is_sent(self, assistant):
        page, model = assistant
        model.cloud = True
        self.ask(page)
        preview = page.get_by_label("Text to be sent")
        preview.wait_for()
        assert "Who is busiest?" in preview.inner_text()
        assert model.requests == []
        page.get_by_role("button", name="Send to Claude").click()
        page.get_by_text("The model asked for more data").wait_for()
        assert "family-nas" in preview.inner_text()
        assert len(model.requests) == 1
        page.get_by_role("button", name="Do not send").click()
        page.get_by_text(re.compile("^Cancelled")).wait_for()
        assert len(model.requests) == 1
