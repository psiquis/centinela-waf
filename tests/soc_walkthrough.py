"""Walkthrough of the SOC console in a real browser. pytest does not run it.

Usage, from the root of the repository (it needs Playwright for Python and Chromium):

    .venv/bin/oaw server --demo --listen 127.0.0.1:8791 > /tmp/soc/server.log 2>&1 &
    python3 tests/soc_walkthrough.py /tmp/soc/server.log /tmp/soc

With ``--without-panel`` at the end the panel is left out. The first argument is the output of the server, where the address and the passwords come from; the second,
the folder for the screenshots. It needs a freshly started server. It visits every
screen in English and Spanish, also the local panel (started here) and the static demo opened from its file, and then
goes through the flows in English. It fails if the browser logs an error or a
CSP violation, if there is an unexpected error response, if something overflows at 390 px or if a key of the
translation tables is visible.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import Browser, BrowserContext, Page, expect, sync_playwright

WIDTH, NARROW = {"width": 1440, "height": 900}, {"width": 390, "height": 844}
ERRORS: list[str] = []
RESPONSES: list[tuple[int, str]] = []
WIDTHS: list[tuple[str, int]] = []
TEMPORARY = Path(tempfile.gettempdir()) / "soc"
OUTPUT = Path(sys.argv[2]) if len(sys.argv) > 2 else TEMPORARY


def read_server(file_path: str) -> tuple[str, dict[str, str]]:
    for _ in range(100):
        text = Path(file_path).read_text()
        keys = dict(re.findall(r"^\s+(admin|ana|lucia)\s+(\S+)", text, re.M))
        if len(keys) == 3:
            return re.search(r"http://\S+", text)[0].rstrip("/"), keys
        time.sleep(0.2)
    raise SystemExit("the server has not written the passwords")


PAGES = Path(__file__).resolve().parents[1] / "src" / "oaw"
# every key of the catalog: none may ever be visible
KEYS = sorted(json.loads((PAGES / "locales" / "en.json").read_text(encoding="utf-8")))
UNTRANSLATED = """keys => {
  const texts = [document.body.innerText, document.title];
  for (const e of document.querySelectorAll('[aria-label],[title],[placeholder],option'))
    texts.push(e.getAttribute('aria-label'), e.getAttribute('title'), e.getAttribute('placeholder'), e.textContent);
  const all = texts.filter(Boolean).join('\\n');
  const found = keys.filter(k => k.includes('.') && new RegExp('(^|[^\\\\w./-])' + k.replace(/[.]/g, '\\\\.') + '($|[^\\\\w./-])').test(all));
  return found.concat(all.match(/\\{[a-z_]+\\}/g) || []);
}"""


def exactly(label: str) -> re.Pattern[str]:
    """A label as it is written, and not one that only contains it."""
    return re.compile(rf"^{re.escape(label)}( \((optional|opcional)\))?$")


def check_texts(p: Page, name: str) -> None:
    found = p.evaluate(UNTRANSLATED, KEYS)
    assert not found, f"{name}: untranslated: {found}"


OUTSIDE = """() => [...document.querySelectorAll('#messages .toast, #messages .notice, .menu-list:not([hidden]), dialog[open]')]
  .map(e => [e.id || e.className, e.getBoundingClientRect()])
  .filter(([, r]) => r.width && (r.left < -1 || r.right > document.documentElement.clientWidth + 1))
  .map(([name, r]) => `${name}: ${Math.round(r.left)}..${Math.round(r.right)}`)"""


def inside(p: Page, name: str) -> None:
    outside = p.evaluate(OUTSIDE)
    assert not outside, f"{name} at {p.viewport_size['width']} px: outside the window: {outside}"


def capture(p: Page, name: str, *, dark: bool = False) -> None:
    """At 1440 and 390 px. Fails if an error or a key is on screen and notes the width at 390."""
    error = p.locator("#messages .toast.is-bad")
    assert not error.count(), f"{name}: error on screen: {error.all_inner_texts()}"
    check_texts(p, name)
    for schema in ("light", "dark") if dark else ("light",):
        p.emulate_media(color_scheme=schema)
        suffix = "-dark" if schema == "dark" else ""
        for measurement in (WIDTH, NARROW):
            p.set_viewport_size(measurement)
            p.wait_for_timeout(150)
            inside(p, name)
            if measurement is NARROW:
                width = p.evaluate("document.documentElement.scrollWidth")
                WIDTHS.append((name + suffix, width))
            p.screenshot(path=OUTPUT / f"{name}-{measurement['width']}{suffix}.png", full_page=True)
    p.emulate_media(color_scheme="light")
    p.set_viewport_size(WIDTH)


def log_in(p: Page, user: str, key: str) -> None:
    expect(p.get_by_label("User")).to_be_focused()
    p.get_by_label("User").fill(user)
    p.get_by_label("Password").fill(key)
    p.get_by_label("Password").press("Enter")
    expect(p.get_by_role("heading", level=1, name="Overview")).to_be_visible()


def user_menu(p: Page) -> None:
    if p.locator("#open-nav").is_visible():
        p.locator("#open-nav").click()
    p.locator(".nav-user").click()
    expect(p.locator("#user-menu")).to_be_visible()


def log_out(p: Page) -> None:
    user_menu(p)
    p.get_by_role("button", name="Log out").click()
    expect(p.get_by_role("heading", name="Log in")).to_be_visible()


def scope(p: Page, client: str) -> None:
    """Chooses a client, or all of them, in the list on the left."""
    p.locator(".nav-clients a", has=p.get_by_text(client, exact=True)).click()
    expect(p.locator(".nav-clients a[aria-current]")).to_contain_text(client)


def sees(p: Page, screen: str) -> None:
    p.get_by_role("navigation").get_by_role("link", name=re.compile(f"^{screen}")).first.click()
    # until the new screen arrives the previous one is still shown, with its own filters
    expect(p.get_by_role("heading", level=1, name=screen, exact=True)).to_be_visible()


def client_page(p: Page, client: str) -> None:
    scope(p, client)
    expect(p.get_by_role("heading", level=1, name=client)).to_be_visible()


def without_errors(p: Page) -> None:
    expect(p.locator("#messages .toast.is-bad")).to_have_count(0)


def message(p: Page, text: str) -> None:
    expect(p.locator("#messages")).to_contain_text(text)


def wait_for_alerts(p: Page) -> None:
    sees(p, "Alert queue")
    end = time.time() + 180
    while time.time() < end:
        tenants = set(p.locator("#queue tbody td.c-client").all_inner_texts())
        if {"ACME", "Globex"} <= tenants and p.locator("#queue tbody tr[data-id]", has_text="shop.example").count():
            return
        p.wait_for_timeout(2000)
        sees(p, "Overview")
        sees(p, "Alert queue")
    raise AssertionError("the alerts of the demo have not arrived")


def go(p: Page, address: str) -> None:
    p.evaluate("address => { location.hash = address }", address)
    p.wait_for_timeout(600)


def open_alert(p: Page, domain: str) -> str:
    go(p, "queue")
    p.locator("#queue tbody tr[data-id]", has_text=domain).first.locator(".c-service a").click()
    expect(p.locator("#deploy")).to_be_visible()
    return p.url.split("#alert/")[1].split("?")[0]


def tour(p: Page, lang: str) -> None:
    """Every screen, as it is, in one language."""

    def shot(name: str, *, dark: bool = False) -> None:
        p.wait_for_timeout(300)
        capture(p, f"{lang}-{name}", dark=dark)

    expect(p.locator("html")).to_have_attribute("lang", lang)
    go(p, "overview")
    shot("overview", dark=True)
    p.set_viewport_size({"width": 1024, "height": 768})
    p.locator(".nav-scope button").click()
    expect(p.locator("#scope-list")).to_be_visible()
    p.screenshot(path=OUTPUT / f"{lang}-scope-1024.png")
    p.keyboard.press("Escape")
    expect(p.locator("#scope-list")).to_be_hidden()
    p.set_viewport_size(WIDTH)
    go(p, "queue")
    shot("queue", dark=True)
    open_alert(p, "shop.example")
    shot("alert", dark=True)
    p.locator("#reason").fill("Confirmed with the team.")
    p.locator("#do-create").click()
    check_texts(p, f"{lang}-alert-confirm")
    p.screenshot(path=OUTPUT / f"{lang}-alert-confirm-1440.png")
    p.set_viewport_size(NARROW)
    p.screenshot(path=OUTPUT / f"{lang}-alert-confirm-390.png")
    p.set_viewport_size(WIDTH)
    p.keyboard.press("Escape")
    p.locator("#reason").fill("")
    p.set_viewport_size(NARROW)
    p.screenshot(path=OUTPUT / f"{lang}-alert-first-screen-390.png")
    p.set_viewport_size(WIDTH)
    open_alert(p, "customers.example")
    shot("alert-without-rule")
    open_alert(p, "blog.example")
    shot("alert-globex")
    go(p, "tenants/acme")
    expect(p.locator("#s-services")).to_be_visible()
    shot("client", dark=True)
    p.locator("#s-connections ~ .end button").click()
    p.locator("[data-part=new-connection] select").first.wait_for()
    shot("client-new-connection")
    go(p, "service/acme")
    p.locator("form.long-form").wait_for()
    shot("client-new-service", dark=True)
    go(p, "new-client")
    shot("new-client")
    for screen in ("summary", "users", "audit", "password"):
        go(p, screen)
        shot(screen)


def languages(browser: Browser, base: str, keys: dict[str, str]) -> None:
    for lang, user, secret, submit in (("en", "User", "Password", "Log in"), ("es", "Usuario", "Contraseña", "Entrar")):
        context = new_context(browser, base)
        p = new_page(context, base)
        p.goto(f"{base}/?lang={lang}")
        expect(p.get_by_role("button", name=submit)).to_be_visible()
        capture(p, f"{lang}-login")
        p.get_by_label(user).fill("admin")
        p.get_by_label(secret).fill(keys["admin"])
        p.get_by_label(secret).press("Enter")
        expect(p.locator("#overview table").first).to_be_visible()
        if lang == "en":
            wait_for_alerts(p)
        tour(p, lang)
        context.close()


def administers(p: Page, keys: dict[str, str]) -> str:
    log_in(p, "admin", keys["admin"])
    expect(p.locator("#stale")).to_be_hidden()
    sidebar(p)
    themes(p)
    p.get_by_role("link", name="Add a client").click()
    p.get_by_label("Client name").fill("Initech Ibérica")
    expect(p.get_by_label(exactly("ID"))).to_have_value("initech-iberica")
    p.get_by_label(exactly("ID")).fill("initech")
    p.get_by_label(exactly("Contact")).fill("soc@initech.example")
    capture(p, "04-client-new")
    p.get_by_role("button", name="Add client", exact=True).click()
    message(p, "Next step")
    expect(p.get_by_role("link", name="Add a service")).to_have_count(0)  # there is nothing to read from yet
    capture(p, "05-client-empty")

    for ident, kind, secret in (("cloudflare", "cloudflare", "demo"), ("siem", "splunk", "test-token")):
        p.get_by_role("button", name="Add a connection").click()
        p.get_by_label("Connection identifier").fill(ident)
        p.get_by_label(exactly("Type")).select_option(kind)
        if kind == "splunk":
            p.get_by_label(exactly("Address (URL)")).fill("https://siem.example.invalid:8089")
        p.get_by_label(exactly("API token" if kind == "cloudflare" else "Token")).fill(secret)
        p.get_by_role("button", name="Add connection", exact=True).click()
        message(p, f"Connection {ident} added")
    p.get_by_role("button", name="Test the connection cloudflare").click()
    expect(p.get_by_text("Connection OK")).to_be_visible()

    # editing without typing the secret again, because the destination does not change
    p.get_by_role("button", name="Edit cloudflare").click()
    p.get_by_role("button", name="Save connection").click()
    message(p, "Connection cloudflare saved")

    # Akamai, with the logs in Splunk
    p.get_by_role("link", name="Add a service").click()
    p.get_by_label(exactly("Product")).select_option("akamai")
    if p.get_by_role("radio", name="From your SIEM").count():
        expect(p.get_by_role("radio", name="From your SIEM")).to_be_checked()
    p.get_by_label(exactly("ID")).fill("portal")
    p.get_by_label(exactly("Connection")).select_option("siem")
    p.get_by_label(exactly("Domain")).fill("portal.initech.example")
    p.get_by_label("Security configuration (name or id)").fill("initech-portal")
    p.get_by_label("Security policy id").fill("POL_1")
    p.get_by_label(exactly("Index")).fill("waf")
    expect(p.get_by_label(exactly("Query"))).to_have_value(re.compile('index=waf reqHost="portal.initech.example"'))
    expect(p.get_by_text("Not verified against the product")).to_be_visible()
    p.get_by_label("Field format").select_option("cloudflare")
    expect(p.get_by_label(exactly("Query"))).to_have_value(
        re.compile('index=waf ClientRequestHost="portal.initech.example"')
    )
    p.get_by_label("Sensitive paths").fill("/login, /api/payment")
    p.get_by_label("Exceptions").fill("asn=64500 path=/api/health")
    capture(p, "06-service-akamai")
    p.get_by_role("button", name="Add service").click()
    message(p, "Service portal added")

    # Cloudflare, with the simulated account
    p.get_by_role("link", name="Add a service").click()
    expect(p.get_by_label(exactly("Product"))).to_have_value("cloudflare")
    expect(p.get_by_role("radio", name="From the WAF's own API")).to_be_checked()
    p.get_by_label(exactly("ID")).fill("shop")
    domain = p.get_by_label(exactly("Domain"))
    expect(domain.locator("option", has_text="new.example")).to_have_count(1)
    domain.select_option(domain.locator("option", has_text="new.example").get_attribute("value"))
    expect(p.get_by_label("Zone name")).to_have_value("new.example")
    p.get_by_label("Sensitive paths").fill("/login")
    p.get_by_role("button", name="Test", exact=True).click()
    expect(p.get_by_text("Reading OK")).to_be_visible()
    capture(p, "07-service-cloudflare")
    p.get_by_role("button", name="Add service").click()
    message(p, "Service shop added")

    p.get_by_role("button", name="Edit: Notifications").click()
    p.get_by_role("checkbox", name="Notify via Slack").check()
    slack = p.get_by_role("group", name="Slack")
    slack.get_by_label("Channel address (URL)").fill("https://hooks.example.invalid/T0/hook-secret")
    p.get_by_role("button", name="Save notifications").click()
    message(p, "Notifications saved")
    # without typing the address again, it is kept
    p.get_by_role("button", name="Edit: Notifications").click()
    p.get_by_role("button", name="Save notifications").click()
    message(p, "Notifications saved")
    assert "hook-secret" not in p.content() and "test-token" not in p.content()

    unfold(p, "portal.initech.example")
    p.get_by_role("link", name="Edit service portal").click()
    expect(p.get_by_label("Exceptions")).to_have_value("asn=64500 path=/api/health")
    p.get_by_label("How often it is analyzed").select_option("15")
    # leaving with something unsaved is asked about, and staying keeps it
    p.get_by_role("navigation").get_by_role("link", name="Overview").click()
    expect(p.get_by_role("dialog")).to_contain_text("not been saved")
    p.get_by_role("dialog").get_by_role("button", name="Cancel").click()
    expect(p.get_by_label("How often it is analyzed")).to_have_value("15")
    p.get_by_role("button", name="Save service").click()
    # that SIEM does not exist: its check has failed, and saving on top of it is asked
    expect(p.get_by_role("dialog")).to_contain_text("failed")
    capture(p, "07b-save-anyway")
    p.get_by_role("button", name="Save anyway").click()
    message(p, "Service portal saved")
    p.wait_for_timeout(3000)
    p.get_by_role("button", name="Refresh").click()
    p.wait_for_timeout(500)
    unfold(p, "portal.initech.example")
    capture(p, "08-client-full")
    p.get_by_role("button", name="Remove the service portal").click()
    capture(p, "09-confirm-removal")
    p.get_by_role("dialog").get_by_role("button", name="Remove", exact=True).click()
    message(p, "Removed the service portal")
    unfold(p, "portal.initech.example")
    p.get_by_role("button", name="Reactivate the service portal").click()
    message(p, "Reactivated the service portal")

    unfold(p, "new.example")
    p.get_by_role("button", name="Known actors: shop").click()
    zone = p.get_by_role("region", name="Known actors for shop")
    zone.get_by_label("Network (ASN)").fill("64600")
    zone.get_by_label("Who it is").fill("Billing integration")
    zone.get_by_role("button", name="Add actor").click()
    message(p, "Actor added")
    capture(p, "09b-actors")
    zone.get_by_role("button", name="Remove Billing integration").click()
    expect(zone).to_contain_text("None")
    p.get_by_role("button", name="Announce a deployment: shop").click()
    zone = p.get_by_role("region", name="Deployments for shop")
    zone.get_by_label("What is being deployed").fill("New version of the app")
    zone.get_by_role("button", name="Announce deployment").click()
    message(p, "Deployment recorded")
    zone.get_by_role("button", name="Remove New version of the app").click()
    expect(zone).to_contain_text("No deployment in progress")

    # the scope follows the client being managed: back to all of them
    scope(p, "All clients")
    long_name(p)
    scope(p, "All clients")
    sees(p, "Users")
    p.get_by_role("button", name="Create a user").click()
    p.get_by_label("User name").fill("marta")
    p.get_by_label(exactly("Initial password")).fill("a long initial password")
    p.get_by_role("checkbox", name="Initech Ibérica", exact=True).check()
    capture(p, "10-user-new")
    p.get_by_role("button", name="Create user", exact=True).click()
    message(p, "User marta created")
    p.get_by_role("button", name="Edit marta").click()
    p.get_by_label(exactly("Role")).select_option("read-only")
    capture(p, "11-users")
    p.get_by_role("button", name="Save user").click()
    message(p, "User marta saved")

    p.get_by_role("button", name="Remove the user marta").click()
    p.get_by_role("dialog").get_by_role("button", name="Remove", exact=True).click()
    message(p, "Removed the user marta")
    p.get_by_role("button", name="Reactivate the user marta").click()
    message(p, "Reactivated the user marta")

    sees(p, "Metrics")
    expect(p.get_by_role("table", name="Alerts by client")).to_contain_text("ACME")
    capture(p, "11b-summary")
    with p.expect_download() as downloaded:
        p.get_by_role("button", name="Download the report (CSV)").click()
    assert downloaded.value.suggested_filename.endswith(".csv"), downloaded.value.suggested_filename

    sees(p, "Audit log")
    p.get_by_role("tab", name="Decisions on alerts").press("ArrowRight")
    expect(p.get_by_role("table", name="Administration changes")).to_contain_text("marta")
    capture(p, "12-audit-admin")

    scope(p, "Globex")
    sees(p, "Alert queue")
    expect(p.locator("#queue tbody tr[data-id]").first).to_contain_text("blog.example")
    expect(p.locator("#queue .c-client")).to_have_count(0)  # with one client its column says nothing
    p.locator("#queue tbody th a").first.click()
    expect(p.get_by_role("heading", name="Decision")).to_be_visible()
    expect(p.locator("#do-create")).to_have_count(0)
    expect(p.locator("#do-approve")).to_have_count(1)
    capture(p, "13-detail-globex")
    with p.expect_download() as downloaded:
        p.get_by_role("button", name="Download as a file").click()
    assert downloaded.value.suggested_filename.endswith("-cloudflare.txt"), downloaded.value.suggested_filename
    p.get_by_role("button", name="Copy the rule").click()
    message(p, "Rule copied")
    foreign = p.url.split("#alert/")[1].split("?")[0]
    decide_by_hand(p)
    log_out(p)
    return foreign


def unfold(p: Page, domain: str) -> None:
    row = p.locator(".expander", has_text=domain)
    if row.get_attribute("aria-expanded") == "false":
        row.click()
    expect(row).to_have_attribute("aria-expanded", "true")


def sidebar(p: Page) -> None:
    """Every client is on the left with its count, one click away, and says when the screen is about it."""
    names = [x.split("\n")[0] for x in p.locator(".nav-clients li").all_inner_texts()]
    assert names[0] == "All clients" and {"ACME", "Globex"} <= set(names), names
    expect(p.locator(".nav-clients a").first).to_have_attribute("aria-current", "true")
    p.locator("#overview th.c-client a", has_text="Globex").click()
    expect(p.get_by_role("heading", level=1, name="Globex")).to_be_visible()
    expect(p.locator(".nav-clients a[aria-current=page]")).to_contain_text("Globex")
    capture(p, "03-client")
    p.get_by_role("link", name="View alerts").click()
    expect(p.get_by_role("heading", level=1, name="Alert queue")).to_be_visible()
    expect(p.locator(".nav-clients a[aria-current=true]")).to_contain_text("Globex")
    # from the queue, all the clients are the same queue without the scope, and there the column is back
    scope(p, "All clients")
    expect(p.get_by_role("heading", level=1, name="Alert queue")).to_be_visible()
    cell = p.locator("#queue tbody td.c-client a").first
    name = cell.inner_text()
    cell.click()
    expect(p.get_by_role("heading", level=1, name=name)).to_be_visible()
    sees(p, "Overview")
    # on a phone the list is in a drawer that takes the focus and gives it back
    p.set_viewport_size(NARROW)
    p.locator("#open-nav").click()
    expect(p.locator("#nav .nav-list a").first).to_be_focused()
    p.screenshot(path=OUTPUT / "03b-drawer-390.png")
    p.keyboard.press("Escape")
    expect(p.locator("#open-nav")).to_be_focused()
    p.set_viewport_size(WIDTH)


def themes(p: Page) -> None:
    """The page follows the system until one is chosen, and then it is remembered."""
    background = "getComputedStyle(document.body).backgroundColor"
    light = p.evaluate(background)
    p.get_by_role("button", name="Theme").click()
    p.get_by_role("button", name="Dark", exact=True).click()
    dark = p.evaluate(background)
    assert dark != light, dark
    p.reload()
    expect(p.locator("#overview table").first).to_be_visible()
    assert p.evaluate(background) == dark
    p.get_by_role("button", name="Theme").click()
    expect(p.locator("#theme-menu [aria-current=true]")).to_have_text("Dark")
    p.get_by_role("button", name="Follow the system").click()
    assert p.evaluate(background) == light and p.evaluate("localStorage.getItem('oaw.theme')") is None


def decide_by_hand(p: Page) -> None:
    """One decision from beginning to end: the brief, the reason, the approval, the rule put in and taken out."""
    brief = p.locator("#brief")
    expect(brief.locator(".brief-lead")).not_to_be_empty()
    expect(brief.locator(".source")).to_contain_text(re.compile("Generated from the figures|Written by"))
    p.locator("#do-approve").click()  # not sent without a reason
    expect(p.locator("#reason")).to_be_focused()
    expect(p.locator("#reason")).to_have_attribute("aria-invalid", "true")
    p.locator("#reason").fill("Confirmed with the client.")
    p.locator("#ticket").fill("CHG-7")
    p.locator("#do-approve").click()
    message(p, "Rule approved")
    expect(p.locator(".state-of-alert")).to_contain_text("not yet in")
    p.locator("#reason").fill("Added in the console.")
    p.locator("#do-applied").click()
    message(p, "added by hand")
    expect(p.locator(".defrow")).to_contain_text("Active in the WAF")
    capture(p, "13b-applied-by-hand")
    p.locator("#do-withdrawn").click()
    message(p, "no longer in place")
    history = p.locator("section", has=p.locator("#s-history"))
    expect(history).to_contain_text("Reference: CHG-7")
    expect(history).to_contain_text("Marked as applied by hand")


LONG_NAME = "Initech Ibérica Servicios Industriales y Logísticos del Noroeste Peninsular, S. A. U. y Cí"


def long_name(p: Page) -> None:
    """A client with a 90-character name must not widen the page nor push anything off it."""
    assert len(LONG_NAME) == 90, len(LONG_NAME)
    sees(p, "Overview")
    p.get_by_role("link", name="Add a client").click()
    p.get_by_label("Client name").fill(LONG_NAME)
    p.get_by_label(exactly("ID")).fill("long-name")
    p.get_by_role("button", name="Add client", exact=True).click()
    message(p, "Next step")
    capture(p, "09c-long-name")
    p.set_viewport_size(NARROW)
    message(p, "Next step")
    p.locator(".mobilebar .scope-button").click()
    inside(p, "drawer with a long name")
    p.screenshot(path=OUTPUT / "09d-drawer-long-name-390.png")
    p.locator(".nav-user").click()
    inside(p, "user menu")
    p.screenshot(path=OUTPUT / "09e-user-menu-390.png")
    p.keyboard.press("Escape")
    p.keyboard.press("Escape")
    p.set_viewport_size(WIDTH)


def analyze(p: Page, keys: dict[str, str]) -> str:
    log_in(p, "ana", keys["ana"])
    expect(p.get_by_role("navigation").get_by_role("link", name="Users")).to_have_count(0)
    scope(p, "ACME")
    sees(p, "Alert queue")
    p.locator("#f-priority").select_option("3")
    p.wait_for_timeout(500)
    capture(p, "14-queue-filtered")
    without_errors(p)
    p.locator("#f-priority").select_option("")
    row = p.locator("#queue tbody tr[data-id]", has_text="shop.example")
    expect(p.locator("#queue tbody .headline").first).not_to_be_empty()
    expect(row.first).to_be_visible()
    expect(p.locator("#queue tbody tr[data-id]", has_text="blog.example")).to_have_count(0)
    capture(p, "02-queue", dark=True)

    # the age of every alert and the search box, which filters without asking the server
    expect(p.locator("#queue [data-created]").first).to_have_text(re.compile(r"(^<1 min| min| h| d)$"))
    total = p.locator("#queue tbody tr[data-id]").count()
    p.locator("#f-search").fill("SHOP")
    expect(p.locator("#queue tbody tr[data-id]:visible").first).to_contain_text("shop.example")
    for text in p.locator("#queue tbody tr[data-id]:visible").all_inner_texts():
        assert "shop.example" in text, text
    p.locator("#f-search").fill("nothing-like-this")
    expect(p.get_by_text("matches the search")).to_be_visible()
    expect(p.locator("#queue tbody tr[data-id]:visible")).to_have_count(0)
    p.locator("#f-search").fill("")
    expect(p.locator("#queue tbody tr[data-id]:visible")).to_have_count(total)

    # each head puts the rows in order and says which one is in force
    p.locator("#queue [data-sort=when]").click()
    expect(p.locator("#queue th[aria-sort]")).to_have_text("Detected")
    p.locator("#queue [data-sort=when]").click()
    expect(p.locator("#queue th[aria-sort=ascending]")).to_have_text("Detected")
    created = [int(x) for x in p.locator("#queue [data-created]").evaluate_all("l => l.map(e => e.dataset.created)")]
    assert created == sorted(created), created
    expect(p.locator("#queue [data-sort=when]")).to_be_focused()
    p.locator("#queue [data-sort=severity]").click()
    expect(p.locator("#queue th[aria-sort=descending]")).to_have_text("Severity")

    # the keyboard: j and k move the selection, Enter opens
    p.locator("h1").click()
    p.keyboard.press("j")
    p.keyboard.press("k")
    chosen = p.locator("#queue tr[aria-current=true]")
    expect(chosen).to_have_count(1)
    first = chosen.get_attribute("data-id")
    expect(p).to_have_title(re.compile(r"^\(\d+\) Alert queue"))
    # the refresh neither loses the selected row nor redraws if nothing has changed
    p.evaluate("document.querySelector('#queue tbody tr[data-id]').dataset.mark = '1'")
    p.wait_for_timeout(16_000)
    assert p.locator("#queue tr[aria-current=true]").get_attribute("data-id") == first
    expect(p.locator("#queue tr[data-mark]")).to_have_count(1)
    p.keyboard.press("Enter")
    expect(p.get_by_role("heading", name="Decision")).to_be_visible()
    p.keyboard.press("Escape")
    expect(p.locator(f"#queue tr[data-id='{first}'] .c-service a")).to_be_focused()
    # marked rows change the bar at the bottom for what can be done with them
    p.keyboard.press("x")
    expect(p.locator("#bulk")).to_contain_text("1 selected")
    capture(p, "14c-queue-selected")
    p.get_by_role("button", name="Clear").click()
    expect(p.locator("#bulk")).to_be_hidden()
    p.keyboard.press("/")
    expect(p.locator("#f-search")).to_be_focused()

    row.first.locator(".c-service a").click()
    lost_connection(p)
    pid = p.url.split("#alert/")[1].split("?")[0]
    another_in_parallel(p, keys, pid)
    p.get_by_label("Assigned to").select_option("ana")
    message(p, "Alert assigned to ana")
    p.get_by_label("New note").fill("Checking with the client <b>before</b> closing.")
    p.get_by_role("button", name="Add note").click()
    message(p, "Note added")
    expect(p.get_by_text("<b>before</b>")).to_be_visible()
    p.get_by_label(exactly("Reason")).fill("An obvious scanner.")
    capture(p, "15-detail-cloudflare", dark=True)
    create = p.locator("#do-create")
    expect(create).to_contain_text("experimental")
    create.click()
    expect(p.get_by_role("dialog")).to_contain_text("it has been tried once")
    p.screenshot(path=OUTPUT / "16-confirm-create-1440.png")
    p.get_by_role("button", name="Cancel").click()
    p.locator("#ticket").fill("CHG-1024")
    create.click()
    p.get_by_role("button", name="Create the rule").click()
    message(p, "Rule created in the WAF")
    expect(p.locator(".state-of-alert")).to_contain_text("Rule live in Cloudflare until")
    expect(p.get_by_text("Reference: CHG-1024")).to_be_visible()
    capture(p, "17-detail-approved")

    sees(p, "Alert queue")
    p.locator("#f-status").select_option("pending")
    p.wait_for_timeout(500)
    if p.locator("#queue tbody tr[data-id]").count():
        p.locator("#queue tbody th a").first.click()
        p.get_by_role("button", name="Legitimate traffic", exact=True).click()
        expect(p.get_by_role("dialog")).to_be_visible()
        p.get_by_role("button", name="Close as legitimate").click()  # not sent without a reason
        expect(p.get_by_role("dialog")).to_be_visible()
        p.get_by_role("dialog").get_by_label(exactly("Reason")).fill("It is the nightly backup of the client.")
        capture_dialog = OUTPUT / "18-confirm-close-390.png"
        p.set_viewport_size(NARROW)
        p.screenshot(path=capture_dialog)
        p.set_viewport_size(WIDTH)
        p.get_by_role("button", name="Close as legitimate").click()
        message(p, "closed as legitimate traffic")
    sees(p, "Alert queue")
    p.locator("#f-status").select_option("expired")
    expect(p.get_by_text("No alerts with these filters")).to_be_visible()
    capture(p, "19-queue-empty")
    sees(p, "Audit log")
    expect(p.get_by_role("tab", name="Administration changes")).to_have_count(0)
    capture(p, "20-audit-analyst")
    user_menu(p)
    p.get_by_role("link", name="Change my password").click()
    p.get_by_label("Current password").fill("this is not the one of ana")
    p.get_by_label(exactly("New password")).fill("a much longer passphrase")
    p.get_by_label("Repeat the new password").fill("a much longer passphrase")
    p.get_by_role("button", name="Change password", exact=True).click()
    expect(p.locator("#view .inline-error")).to_contain_text("current password is not correct")
    p.get_by_label("Current password").fill(keys["ana"])
    p.get_by_role("button", name="Change password", exact=True).click()
    message(p, "Password changed")
    capture(p, "21-my-password")
    log_out(p)
    return pid


def lost_connection(p: Page) -> None:
    """With the server gone nothing is dimmed, the actions say they are off and nothing is sent."""
    expect(p.locator("#do-approve")).to_be_visible()
    p.route("**/api/**", lambda route: route.abort())
    expect(p.locator("#stale")).to_be_visible(timeout=25_000)
    expect(p.locator("#stale")).to_contain_text("No connection to the server")
    expect(p.locator("#do-approve")).to_have_attribute("aria-disabled", "true")
    capture_stale = OUTPUT / "14b-lost-connection-1440.png"
    p.screenshot(path=capture_stale, full_page=True)
    p.locator("#do-approve").click(force=True)
    message(p, "Not sent")
    p.unroute("**/api/**")
    expect(p.locator("#stale")).to_be_hidden(timeout=25_000)
    expect(p.locator("#do-approve")).not_to_have_attribute("aria-disabled", "true")
    p.locator("#messages button").click()


def another_in_parallel(p: Page, keys: dict[str, str], pid: str) -> None:
    """The administrator takes the alert while the analyst is typing: she is told and nothing is erased."""
    p.get_by_label(exactly("Reason")).fill("half typed")
    p.get_by_label("New note").fill("draft of a note")
    p.get_by_label("New note").focus()
    base = p.url.split("#")[0]
    another = p.context.browser.new_context()
    hdr = {"X-OAW": "1"}
    assert another.request.post(base + "api/login", data={"user": "admin", "password": keys["admin"]}, headers=hdr).ok
    assert another.request.post(base + f"api/proposals/{pid}/assign", data={"user": "admin"}, headers=hdr).ok
    expect(p.locator("#messages")).to_contain_text("admin assigned this alert to admin", timeout=25_000)
    expect(p.get_by_label(exactly("Reason"))).to_have_value("half typed")
    expect(p.get_by_label("New note")).to_have_value("draft of a note")
    expect(p.get_by_label("New note")).to_be_focused()
    another.close()


def query(p: Page, keys: dict[str, str], of_acme: str) -> None:
    log_in(p, "lucia", keys["lucia"])
    sees(p, "Alert queue")
    p.locator("#f-status").select_option("")
    p.wait_for_timeout(500)
    assert set(p.locator("#queue tbody td.c-client").all_inner_texts()) == {"Globex"}
    p.locator("#queue tbody th a").first.click()
    expect(p.get_by_text("read-only on this client").first).to_be_visible()
    for name in (
        "Approve",
        "Legitimate traffic",
        "handled elsewhere",
        "Known actor",
        "Add note",
    ):
        expect(p.get_by_role("button", name=re.compile(name))).to_have_count(0)
    expect(p.locator("#assignee")).to_have_count(0)
    capture(p, "22-detail-read-only")
    p.evaluate("id => { location.hash = 'alert/' + id }", of_acme)
    expect(p.get_by_text("It does not exist, or you do not have access to it.")).to_be_visible()
    expect(p.locator("#stale")).to_be_hidden()
    sees(p, "Overview")
    expect(p.locator(".nav-clients li")).to_have_count(2)
    expect(p.get_by_role("link", name="ACME")).to_have_count(0)
    expect(p.get_by_role("link", name="Add a client")).to_have_count(0)
    expect(p.get_by_role("link", name="Users")).to_have_count(0)
    capture(p, "23-overview-read-only")
    client_page(p, "Globex")
    expect(p.get_by_role("button", name="Edit")).to_have_count(0)
    expect(p.get_by_role("heading", name="Services")).to_be_visible()
    capture(p, "24-client-read-only")
    # the session is closed underneath: any 401 goes back to the login page
    p.context.clear_cookies()
    p.get_by_role("navigation").get_by_role("link", name="Alert queue").click()
    expect(p.get_by_text("The session has ended")).to_be_visible()


def new_context(browser: Browser, base: str) -> BrowserContext:
    context = browser.new_context(viewport=WIDTH, locale="en-US", accept_downloads=True)
    if base.startswith("http"):
        context.grant_permissions(["clipboard-read", "clipboard-write"], origin=base)
    context.add_init_script(
        "document.addEventListener('securitypolicyviolation',"
        " e => console.error('CSP: ' + e.violatedDirective + ' ' + e.sourceFile + ':' + e.lineNumber))"
    )
    return context


def new_page(context: BrowserContext, base: str) -> Page:
    p = context.new_page()
    p.set_default_timeout(20_000)
    # error codes of the server are checked apart: the browser logs them as "Failed to load"
    p.on("console", lambda m: m.type in ("error", "warning") and not m.text.startswith("Failed to load resource")
         and ERRORS.append(m.text))  # fmt: skip
    p.on("pageerror", lambda e: ERRORS.append(str(e)))
    p.on("response", lambda r: r.status >= 400 and RESPONSES.append((r.status, r.url.removeprefix(base))))
    return p


def panel_tour(browser: Browser) -> None:
    """The panel of one machine, started here in demo mode: the wizard and a decision, in each language."""
    command = [
        str(PAGES.parents[1] / ".venv" / "bin" / "oaw"),
        "panel",
        "--demo",
        "--no-browser",
        "--port",
        "8793",
    ]
    for lang, words in (
        ("en", ("Connect and find my domains", "Check the connection", "Start watching")),
        ("es", ("Conectar y buscar mis dominios", "Comprobar la conexión", "Empezar a vigilar")),
    ):
        connect, check, start = words
        server = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            address = next(re.search(r"http://\S+", line)[0] for line in server.stdout if "http://" in line)
            base = address.split("/?")[0]
            context = new_context(browser, base)
            p = new_page(context, base)
            p.goto(address)
            p.goto(f"{base}/?lang={lang}")

            def shot(name: str, p: Page = p, lang: str = lang) -> None:
                p.wait_for_timeout(300)
                capture(p, f"{lang}-panel-{name}")

            p.get_by_role("button", name=connect).click()
            expect(p.locator(".zones")).to_be_visible()
            expect(p.locator("#w-connect")).to_be_focused()
            shot("1-waf")
            p.locator("#w-next").click()
            p.get_by_role("button", name=check).click()
            expect(p.locator(".notice.good")).to_be_visible()
            expect(p.locator("#w-check")).to_be_focused()
            shot("2-logs")
            p.locator("#w-next").click()
            p.locator("#o-model-none").click()
            expect(p.locator("#o-model-none")).to_be_focused()
            shot("3-model")
            p.locator("#w-next").click()
            p.locator("#c-apply").check()
            shot("4-settings")
            p.get_by_role("button", name=start).click()
            card = p.locator("details.proposal", has=p.locator("button[id^='apply-']")).first
            expect(card).to_be_visible(timeout=120_000)
            shot("5-board")
            if card.get_attribute("open") is None:
                card.locator("summary").first.click()
            card.locator("button[id^='legitimate-']").click()  # without a name it is not sent
            expect(p.locator("#person")).to_have_attribute("aria-invalid", "true")
            p.locator("#person").fill("Marta")
            card.locator("button[id^='legitimate-']").click()  # nor is a rejection without a reason
            expect(card.locator("textarea")).to_have_attribute("aria-invalid", "true")
            shot("6-reason-required")
            card.locator("textarea").fill("It is the nightly backup.")
            card.locator("textarea").fill("")
            card.locator("button[id^='apply-']").click()  # nor is a rule created without one
            expect(card.locator("textarea")).to_have_attribute("aria-invalid", "true")
            card.locator("textarea").fill("Scanner confirmed with the team.")
            card.locator("button[id^='apply-']").click()
            expect(p.get_by_role("dialog")).to_be_visible()
            p.screenshot(path=OUTPUT / f"{lang}-panel-7-confirm-1440.png")
            p.get_by_role("dialog").locator("button.primary").click()
            expect(p.locator("#messages .notice.good")).to_be_visible()
            shot("8-created")
            context.close()
        finally:
            server.terminate()
            server.wait(timeout=30)


STATIC = PAGES.parents[1] / "docs" / "demo" / "index.html"


def static_tour(browser: Browser) -> None:
    """The static demo opened from a file: every screen in both languages, and not one request besides the page."""
    document = STATIC.as_uri()
    for lang in ("en", "es"):
        context = new_context(browser, "file://")
        p = new_page(context, "file://")
        requests: list[str] = []
        p.on("request", lambda r, seen=requests: seen.append(r.url))
        p.goto(f"{document}?lang={lang}")

        def shot(name: str, *, dark: bool = False, p: Page = p, lang: str = lang) -> None:
            p.wait_for_timeout(300)
            capture(p, f"{lang}-static-{name}", dark=dark)

        expect(p.locator("#outside .banner")).to_be_visible()
        shot("login", dark=True)
        p.locator("[data-role=admin]").click()
        expect(p.locator("#overview table").first).to_be_visible()
        shot("overview", dark=True)
        go(p, "queue")
        shot("queue", dark=True)
        go(p, "queue")
        p.locator("#queue tbody tr[data-id]", has_text="shop.northwind.example").first.locator(".c-service a").click()
        expect(p.locator("#deploy")).to_be_visible()
        expect(p.locator("#brief .evidence li")).not_to_have_count(0)
        expect(p.locator("#brief .reviews details")).to_have_count(3)
        p.locator("#brief .reviews summary").first.click()
        shot("alert", dark=True)
        p.locator("#reason").fill("Confirmed with the team.")
        p.locator("#do-create").click()
        check_texts(p, f"{lang}-static-confirm")
        p.get_by_role("dialog").locator("button[type=submit]").click()
        expect(p.locator("#messages .toast[role=status]")).to_be_visible()
        shot("alert-created")
        for domain in (
            "booking.harbor.example",
            "portal.meridian.example",
            "news.quarry.example",
            "app.harbor.example",
            "patients.meridian.example",
            "video.quarry.example",
        ):
            open_alert(p, domain)
            shot("alert-" + domain.split(".")[1] + "-" + domain.split(".")[0])
        p.locator("#new-note").fill("A note written in the demo")
        p.locator("form", has=p.locator("#new-note")).locator("button[type=submit]").click()
        expect(p.get_by_text("A note written in the demo")).to_be_visible()
        p.locator("#assignee").select_option("admin")
        expect(p.locator("#messages .toast[role=status]").last).to_be_visible()
        for status in ("approved", "expired", "legitimate", "rejected", "handled_elsewhere"):
            go(p, "queue")
            p.locator("#f-status").select_option(status)
            p.wait_for_timeout(500)
            p.locator("#queue tbody th a").first.click()
            expect(p.locator("#deploy")).to_be_visible()
            shot("alert-status-" + status)
        go(p, "queue")
        p.locator("#f-status").select_option("pending")
        for client in ("northwind", "harbor", "meridian", "quarry"):
            go(p, f"tenants/{client}?client={client}")
            expect(p.locator("#s-services")).to_be_visible()
            shot("client-" + client)
        go(p, "service/harbor")
        p.locator("form.long-form").wait_for()
        # changing the WAF says again what its own API gives
        choice = p.locator("input[name=log-source]")
        p.locator(".form-row select").first.select_option("akamai")
        expect(choice.last).to_be_disabled()
        p.locator(".form-row select").first.select_option("f5_xc")
        choice.last.check()
        shot("client-new-service", dark=True)
        go(p, "models")  # it asks first: the form has changes
        p.get_by_role("dialog").locator("button[type=submit]").click()
        p.locator("#agent-writer-model").wait_for()
        shot("models", dark=True)
        for screen in ("summary", "users", "audit", "password"):
            go(p, screen)
            shot(screen)
        other = [u for u in requests if not u.startswith(("data:", "blob:")) and u.split("?")[0] != document]
        assert not other, f"the static demo asked for something else: {other}"
        context.close()
    for role in ("analyst", "read-only"):
        context = new_context(browser, "file://")
        p = new_page(context, "file://")
        p.goto(document)
        p.locator(f"[data-role={role}]").click()
        expect(p.locator("#overview table").first).to_be_visible()
        capture(p, f"en-static-overview-{role}")
        go(p, "queue")
        p.locator("#queue tbody th a").first.click()
        expect(p.locator("#deploy")).to_be_visible()
        capture(p, f"en-static-alert-{role}")
        context.close()


def main() -> None:
    base, keys = read_server(sys.argv[1] if len(sys.argv) > 1 else str(TEMPORARY / "server.log"))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        p = None
        try:
            if "--without-panel" not in sys.argv:
                panel_tour(browser)
            static_tour(browser)
            languages(browser, base, keys)
            context = new_context(browser, base)
            p = new_page(context, base)
            p.goto(base + "/")
            expect(p.get_by_role("heading", name="Log in")).to_be_visible()
            p.get_by_label("User").fill("admin")
            p.get_by_label("Password").fill("this is not the one")
            p.get_by_label("Password").press("Enter")
            expect(p.get_by_text("Wrong user name or password.")).to_be_visible()
            p.get_by_label("User").focus()
            globex = administers(p, keys)
            acme = analyze(p, keys)
            assert globex != acme
            query(p, keys, acme)
        except BaseException:
            if p:
                p.screenshot(path=OUTPUT / "failure.png", full_page=True)
            raise
        finally:
            print("console errors:", ERRORS or "none")
            print("responses >= 400:", RESPONSES)
            browser.close()

    expected_windows = {
        (401, "/api/session"),
        (401, "/api/login"),
        (422, "/api/my-password"),
        (502, "/api/tenants/initech/connections/siem/test"),  # that SIEM does not exist: the connection says Failing
        (404, f"/api/proposals/{acme}"),
        (404, "/api/models"),  # a server without the settings of the models
    }
    odd = [r for r in RESPONSES if r not in expected_windows]
    widths = [a for a in WIDTHS if a[1] > NARROW["width"]]
    print("overflows at 390 px:", widths or "none", f"({len(WIDTHS)} screens measured)")
    assert not ERRORS and not odd and not widths, (ERRORS, odd, widths)
    print("walkthrough OK")


if __name__ == "__main__":
    main()
