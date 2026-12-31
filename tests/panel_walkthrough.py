"""The local panel in a real browser: the wizard, the board, one alert and one decision, in demo mode.

Not part of pytest: it needs Playwright and Chromium. From the root of the repository::

    PYTHONPATH=src python tests/panel_walkthrough.py [folder for screenshots]

With a different interpreter for Playwright than for the panel, set ``OAW_PYTHON`` to the one that runs ``oaw``.
It fails on any console error, on a page wider than the window and on a missed expectation.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

SHOTS = Path(sys.argv[1]) if len(sys.argv) > 1 else None
ERRORS: list[str] = []


def fits(p: Page, where: str) -> None:
    extra = p.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
    assert extra <= 0, f"{where}: the page is {extra}px wider than the window"


def shot(p: Page, name: str, *, full: bool = False) -> None:
    p.wait_for_timeout(250)
    fits(p, name)
    if SHOTS:
        p.screenshot(path=SHOTS / f"{name}.png", full_page=full)


def both(p: Page, name: str) -> None:
    for scheme in ("dark", "light"):
        p.emulate_media(color_scheme=scheme)  # type: ignore[arg-type]
        shot(p, f"{name}-{scheme}")
    p.emulate_media(color_scheme="dark")


def tour(p: Page, base: str, lang: str) -> None:
    text = {
        "en": ("Connect and find my domains", "Check the connection", "Start watching"),
        "es": ("Conectar y buscar mis dominios", "Comprobar la conexión", "Empezar a vigilar"),
    }[lang]
    english = lang == "en"
    p.goto(f"{base}/?lang={lang}")
    expect(p.locator("#view h1")).to_be_visible()
    p.get_by_role("button", name=text[0]).click()
    expect(p.locator(".zones")).to_be_visible()
    expect(p.locator("#w-connect")).to_be_focused()
    if english:
        both(p, "1-waf")
    p.locator("#w-next").click()
    expect(p.locator("#o-origin-api")).to_be_checked()
    p.locator("#o-origin-siem").check()
    expect(p.locator("#o-siem-splunk")).to_be_visible()
    if english:
        shot(p, "2-logs-siem-dark")
    p.locator("#o-origin-api").check()
    p.get_by_role("button", name=text[1]).click()
    expect(p.locator(".notice.is-ok")).to_be_visible()
    expect(p.locator("#w-check")).to_be_focused()
    if english:
        both(p, "2-logs")
    p.locator("#w-next").click()
    p.locator("#o-model-none").check()
    expect(p.locator("#o-model-none")).to_be_focused()
    if english:
        both(p, "3-model")
    p.locator("#w-next").click()
    p.locator("#c-apply").check()
    if english:
        both(p, "4-settings")
    p.get_by_role("button", name=text[2]).click()

    rows = p.locator(".queue tbody tr[data-id]")
    expect(rows.first).to_be_visible(timeout=120_000)
    p.wait_for_timeout(5000)  # the three domains
    if english:
        both(p, "5-board")
    else:
        shot(p, "es-5-board-dark")
    # keyboard: move, search, open
    p.locator("#view h1").focus()
    p.keyboard.press("j")
    p.keyboard.press("k")
    p.keyboard.press("/")
    expect(p.locator("#search")).to_be_focused()
    p.keyboard.type("shop")
    expect(rows).to_have_count(1)
    expect(p.locator("#search")).to_be_focused()
    p.keyboard.press("Escape")
    p.keyboard.press("Enter")
    expect(p).to_have_url(re.compile("#alert/"))
    expect(p.locator("#view h1")).to_have_text("shop.example")
    expect(p.locator("#view h1")).to_be_focused()
    if english:
        both(p, "6-alert")
        shot(p, "6-alert-full-dark", full=True)
    else:
        shot(p, "es-6-alert-dark")

    pid = p.url.split("/")[-1]
    p.locator(f"#legitimate-{pid}").click()  # without a name it is not sent
    expect(p.locator("#person")).to_have_attribute("aria-invalid", "true")
    p.locator("#person").fill("Marta")
    p.locator(f"#apply-{pid}").click()  # nor is a rule created without a reason
    expect(p.locator(f"#reason-{pid}")).to_have_attribute("aria-invalid", "true")
    p.locator(f"#reason-{pid}").fill("Scanner confirmed with the team.")
    p.locator(f"#apply-{pid}").click()
    dialog = p.get_by_role("dialog")
    expect(dialog).to_be_visible()
    expect(dialog.locator(".dialog-foot button").first).to_be_focused()
    shot(p, f"{lang}-7-confirm-dark")
    p.keyboard.press("Escape")
    expect(p.locator(f"#apply-{pid}")).to_be_focused()
    p.locator(f"#apply-{pid}").click()
    p.get_by_role("dialog").locator("button.btn-primary").click()
    expect(p.locator("#messages .toast.is-ok")).to_be_visible()
    expect(p.locator(".defrow .status.is-ok")).to_be_visible()
    if english:
        shot(p, "8-created-dark")

    # preferences, about and the sizes
    p.locator("#nav-about").click()
    expect(p.get_by_role("dialog")).to_be_visible()
    p.keyboard.press("Escape")
    p.locator("#theme").select_option("light")
    expect(p.locator("html")).to_have_attribute("data-theme", "light")
    p.locator("#theme").select_option("auto")
    for width, height in ((1920, 1000), (1024, 800), (390, 844), (360, 740)):
        p.set_viewport_size({"width": width, "height": height})
        shot(p, f"{lang}-alert-{width}")
        p.goto(f"{base}/#alerts")
        expect(rows.first).to_be_visible()
        both(p, f"{lang}-board-{width}") if width == 390 else shot(p, f"{lang}-board-{width}")
        if width == 390:
            p.locator("#menu-button").click()
            expect(p.locator("#main")).to_have_js_property("inert", True)
            shot(p, f"{lang}-drawer-390")
            p.keyboard.press("Escape")
            expect(p.locator("#menu-button")).to_be_focused()
        if width == 1024:
            p.locator("#nav-prefs-button").click()
            expect(p.get_by_role("dialog")).to_be_visible()
            p.keyboard.press("Escape")
        p.goto(f"{base}/#setup")
        expect(p.locator(".wizard")).to_be_visible()
        shot(p, f"{lang}-setup-{width}")
        p.goto(f"{base}/#alert/{pid}")
    p.set_viewport_size({"width": 1440, "height": 900})


def main() -> None:
    if SHOTS:
        SHOTS.mkdir(parents=True, exist_ok=True)
    python = os.environ.get("OAW_PYTHON", sys.executable)
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        for lang in ("en", "es"):
            command = [python, "-m", "oaw", "panel", "--demo", "--no-browser", "--port", "0"]
            server = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                assert server.stdout
                address = next(m[0] for line in server.stdout if (m := re.search(r"http://\S+", line)))
                context = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark")
                p = context.new_page()
                p.set_default_timeout(20_000)
                # refused requests are logged as "Failed to load resource"; the panel shows them itself
                p.on("console", lambda m: m.type in ("error", "warning")
                     and not m.text.startswith("Failed to load resource") and ERRORS.append(m.text))  # fmt: skip
                p.on("pageerror", lambda e: ERRORS.append(str(e)))
                p.goto(address)
                tour(p, address.split("/?")[0], lang)
                context.close()
            finally:
                server.terminate()
                server.wait(timeout=30)
        browser.close()
    assert not ERRORS, ERRORS
    print("panel walkthrough: ok")


if __name__ == "__main__":
    main()
