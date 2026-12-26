"""Takes the README screenshots from demo mode, using the installed Chrome or Edge.

    uv run python scripts/screenshots.py [OLLAMA_MODEL]

With the name of an installed Ollama model, it also takes a picture of a real
answer from the assistant.

A fresh server with an empty temporary database is started for this, so no real
device, address or session can appear in a picture.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import Browser, Error, Page, sync_playwright

OUTPUT = Path(__file__).resolve().parents[1] / "docs" / "screenshots"
PORT = 8799
NAS = "18:b4:30:00:00:17"  # an invented device of the demo network


def launch(playwright) -> Browser:
    for channel in ("chrome", "msedge"):
        try:
            return playwright.chromium.launch(channel=channel)
        except Error:
            continue
    raise SystemExit("Install Chrome or Edge first.")


def start_demo(browser: Browser, link: str) -> None:
    """Demo mode with saved packets, so the packet view has something to show.

    Never take a picture here: the start page lists this computer's own adapters.
    """
    page = browser.new_page()
    page.goto(link)
    page.locator("#keep-demo").check()
    page.get_by_role("button", name="Start demo").click()
    page.wait_for_selector(".mini a")
    page.wait_for_timeout(8000)  # let ten minutes of history load and reach the database
    page.close()


def open_page(browser: Browser, link: str, theme: str, width: int, height: int) -> Page:
    context = browser.new_context(
        viewport={"width": width, "height": height},
        device_scale_factor=1.5,
        color_scheme=theme,
        reduced_motion="reduce",
    )
    page = context.new_page()
    page.goto(link)
    page.wait_for_selector(".mini a")
    page.wait_for_timeout(1500)
    if page.locator(".source").inner_text().find("Demo") < 0 and width > 760:
        raise SystemExit("Refusing to take pictures outside demo mode.")
    return page


def shoot(page: Page, name: str, view: str | None = None) -> None:
    if view:
        page.evaluate("v => location.hash = `#/${v}`", view)
        page.wait_for_timeout(1500)
    page.screenshot(path=OUTPUT / f"{name}.png")
    print(f"{name}.png")


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
        model = sys.argv[1] if len(sys.argv) > 1 else ""
        settings = f"NETSCOPE_AI=ollama\nOLLAMA_MODEL={model}\n" if model else ""
        Path(data, ".env").write_text(settings, encoding="utf-8")
        command = [sys.executable, "-m", "netscope", "--no-browser",
                   "--port", str(PORT), "--data-dir", data]  # fmt: skip
        server = subprocess.Popen(command, stdout=subprocess.PIPE, text=True, cwd=data)
        try:
            link = next(m[0] for line in server.stdout if (m := re.search(r"http://\S+", line)))
            with sync_playwright() as playwright:
                browser = launch(playwright)
                start_demo(browser, link)
                take_all(browser, link)
                if model:
                    ask_assistant(browser, link)
                browser.close()
        finally:
            server.terminate()
            server.wait(10)


def take_all(browser: Browser, link: str) -> None:
    page = open_page(browser, link, "light", 1440, 1000)
    shoot(page, "overview-light")
    page.keyboard.press("Control+k")
    page.get_by_role("combobox", name="Search").fill("al")
    page.wait_for_timeout(300)
    shoot(page, "search")
    page.keyboard.press("Escape")
    shoot(page, "map", "map")
    shoot(page, "device", f"device//{NAS}")
    shoot(page, "encryption", "encryption")
    page.evaluate("location.hash = '#/packets'")
    page.locator(".packets tbody tr").nth(14).click()
    page.wait_for_timeout(1500)
    shoot(page, "packets")

    page = open_page(browser, link, "dark", 1440, 1060)
    shoot(page, "overview-dark")
    page.evaluate("location.hash = '#/alerts'")
    page.locator(".alert.critical summary").first.click()
    page.evaluate("scrollTo(0, 0)")
    page.wait_for_timeout(500)
    shoot(page, "alert-details-dark")
    page.get_by_role("button", name="Privacy mask").click()
    page.wait_for_timeout(1500)
    shoot(page, "privacy-mask-dark", "overview")

    page = open_page(browser, link, "light", 390, 844)
    shoot(page, "mobile")


def ask_assistant(browser: Browser, link: str) -> None:
    page = open_page(browser, link, "light", 1440, 1000)
    page.evaluate("location.hash = `#/assistant`")
    page.get_by_role("textbox", name="Question").fill("What used the most bandwidth today?")
    page.get_by_role("button", name="Ask", exact=True).click()
    page.get_by_text(re.compile("^Done")).wait_for(timeout=300_000)
    page.wait_for_timeout(500)
    shoot(page, "assistant")


if __name__ == "__main__":
    main()
