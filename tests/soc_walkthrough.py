"""Walkthrough of the SOC console in a real browser. pytest does not run it.

Usage, from the root of the repository (it needs Playwright for Python and Chromium):

    .venv/bin/oaw server --demo --listen 127.0.0.1:8791 > /tmp/soc/server.log 2>&1 &
    python3 tests/soc_walkthrough.py /tmp/soc/server.log /tmp/soc

The first argument is the output of the server, where the address and the passwords come from; the second,
the folder for the screenshots. It needs a freshly started server. A second server, with a review panel, is started
from here (soc_with_models.py, with the interpreter of OAW_PYTHON or .venv). It visits every
screen in English and Spanish, also the static demo opened from its file, and then
goes through the flows in English. It fails if the browser logs an error or a
CSP violation, if there is an unexpected error response, if something overflows at 390 px or if a key of the
translation tables is visible.
"""

from __future__ import annotations

import json
import os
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
  // {{name}} is how a mail template is written: it is meant to be read as it is
  return found.concat(all.match(/(?<!\\{)\\{[a-z_]+\\}(?!\\})/g) || []);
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

    # the client's own key for a threat intelligence service: saved, shown as on, never given back, and deleted
    p.get_by_role("button", name="Edit: Threat intelligence").click()
    p.get_by_role("checkbox", name="Use AbuseIPDB").check()
    p.locator("[data-intel-key=abuseipdb]").fill("walkthrough-key")
    capture(p, "05b-intel-form")
    p.locator("[data-part=intel]").get_by_role("button", name="Save").click()
    message(p, "Threat intelligence saved")
    expect(p.locator("[data-part=intel]")).to_contain_text("On")
    expect(p.locator("[data-intel-test=abuseipdb]")).to_be_visible()  # not pressed: it would call the real service
    capture(p, "05c-intel-on")
    p.get_by_role("button", name="Edit: Threat intelligence").click()
    expect(p.locator("[data-intel-key=abuseipdb]")).to_have_value("")
    p.get_by_role("checkbox", name="Delete the saved key").check()
    p.locator("[data-part=intel]").get_by_role("button", name="Save").click()
    expect(p.locator("[data-part=intel]")).to_contain_text("Off")

    # the page of the installation: the lists and their hour. No list is turned on, which would download from outside
    p.get_by_role("link", name=exactly("Threat intelligence")).click()
    expect(p.locator("[data-feed=crawlers]")).not_to_be_checked()
    p.locator("[data-feed-hour]").select_option("3")
    p.locator("[data-feed-own]").fill("203.0.113.0/24")
    capture(p, "05d-intel-page")
    p.get_by_role("button", name="Save lists").click()
    message(p, "Saved")
    expect(p.locator("[data-feed-hour]")).to_have_value("3")
    expect(p.locator("[data-feed-own]")).to_have_value("203.0.113.0/24")
    p.locator("[data-feed-own]").fill("")
    p.get_by_role("button", name="Save lists").click()
    message(p, "Saved")
    p.get_by_role("link", name="Initech Ibérica").first.click()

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

    # two mail notifications for the same client, one of them with its own subject and template
    p.get_by_role("button", name="Edit: Notifications").click()
    for name, to in (("soc", "soc@example.com"), ("customer", "it@customer.example")):
        p.get_by_role("button", name="Add a mail notification").click()
        mail = p.get_by_role("group", name="Email", exact=True).last
        mail.get_by_label(exactly("Name")).fill(name)
        mail.get_by_label("SMTP server").fill("smtp.example.invalid")
        mail.get_by_label("Sender address").fill("oaw@example.com")
        mail.get_by_label(exactly("Recipients")).fill(to)
    mail.get_by_label("Blind copy (BCC)").fill("archive@example.com")
    mail.get_by_text("Subject and template").click()
    mail.get_by_label(exactly("Subject")).fill("{{client}}: {{title}}")
    mail.get_by_label("Message text").fill("Hello,\n\n{{details}}")
    capture(p, "07-notifications-mail")
    p.get_by_role("button", name="Save notifications").click()
    message(p, "Notifications saved")
    expect(p.get_by_text("Email: customer")).to_be_visible()
    p.get_by_role("button", name="Edit: Notifications").click()
    saved = p.get_by_role("group", name="Email: customer")
    expect(saved.get_by_label("Blind copy (BCC)")).to_have_value("archive@example.com")
    saved.get_by_role("button", name="Remove this notification").click()
    p.get_by_role("button", name="Save notifications").click()
    message(p, "Notifications saved")
    expect(p.get_by_text("Email: customer")).to_have_count(0)
    expect(p.get_by_text("Email: soc")).to_be_visible()

    # the mail server of the platform: set once, and a notification then only says to whom
    back = p.url.split("#")[1]
    go(p, "mail-server")
    p.get_by_label("SMTP server").fill("smtp.example.invalid")
    p.get_by_label("Sender address").fill("oaw@example.com")
    p.get_by_role("button", name="Save mail server").click()
    confirm_with_password(p, keys["admin"])
    message(p, "Mail server saved")
    capture(p, "07-mail-server")
    p.get_by_role("button", name="Remove mail server").click()
    p.get_by_role("dialog").get_by_role("button", name="Remove mail server").click()
    confirm_with_password(p, keys["admin"])
    message(p, "Mail server removed")
    go(p, back)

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

    # two profiles on one person, a role per client; the one in use says who has it instead of going
    for name, client, role in (("Night shift", "Initech Ibérica", "Analyst"), ("Auditors", "Globex", "Read-only")):
        p.get_by_role("button", name="Create a profile").click()
        p.get_by_label("Profile name").fill(name)
        p.get_by_label(exactly("Role")).select_option(label=role)
        p.get_by_role("checkbox", name=client, exact=True).check()
        capture(p, "11b-profile-new")
        p.get_by_role("button", name="Create", exact=True).click()
        message(p, f"Profile {name} created")
    p.get_by_role("button", name="Edit marta").click()
    p.get_by_label(exactly("Access")).select_option("profiles")
    p.get_by_role("checkbox", name="Night shift (Analyst)").check()
    p.get_by_role("checkbox", name="Auditors (Read-only)").check()
    expect(p.get_by_text("Read-only on: Globex")).to_be_visible()
    capture(p, "11c-user-with-profiles")
    p.get_by_role("button", name="Save user").click()
    message(p, "User marta saved")
    p.get_by_role("button", name="Remove profile Night shift").click()
    expect(p.get_by_role("dialog")).to_contain_text("marta")
    capture(p, "11d-profile-in-use")
    p.get_by_role("dialog").get_by_role("button", name="Close", exact=True).last.click()
    capture(p, "11e-profiles")
    p.get_by_role("button", name="Edit marta").click()
    p.get_by_label(exactly("Access")).select_option("custom")
    p.get_by_role("button", name="Save user").click()
    message(p, "User marta saved")
    for name in ("Night shift", "Auditors"):
        p.get_by_role("button", name=f"Remove profile {name}").click()
        p.get_by_role("dialog").get_by_role("button", name="Remove", exact=True).click()
        message(p, f"Profile {name} removed")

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
    # every alert, also one whose recommendation card has radio buttons: Escape goes back to the queue
    radios = 0
    for other in p.locator("#queue tbody tr[data-id]").evaluate_all("l => l.map(e => e.dataset.id)"):
        p.locator(f"#queue tr[data-id='{other}'] .c-service a").click()
        expect(p.get_by_role("heading", name="Decision")).to_be_visible()
        found = p.locator("#view input[type=radio]:not([disabled])")
        radios += found.count()
        if found.count():
            found.first.focus()  # also with the focus on the choice itself
        else:
            p.locator("h1").click()
        p.keyboard.press("Escape")
        expect(p.locator(f"#queue tr[data-id='{other}'] .c-service a")).to_be_focused()
    assert radios, "no alert of the demo offers a choice: this step checks nothing"
    p.locator(f"#queue tr[data-id='{first}'] .c-service a").focus()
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
    p.get_by_role("link", name="My account").click()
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


ROOT = PAGES.parents[1]


def as_user(browser: Browser, base: str, keys: dict[str, str], user: str) -> Page:
    p = new_page(new_context(browser, base), base)
    p.goto(base + "/")
    log_in(p, user, keys[user])
    return p


def with_models(browser: Browser) -> None:
    """A server whose alerts are read by a review panel: what it says, what it holds back and how it is set up."""
    python = os.environ.get("OAW_PYTHON", str(ROOT / ".venv" / "bin" / "python"))
    server = subprocess.Popen([python, str(ROOT / "tests" / "soc_with_models.py")], stdout=subprocess.PIPE, text=True)
    try:
        assert server.stdout
        given = json.loads(server.stdout.readline())
        base, keys, fake = given["url"], given["keys"], given["fake"]
        admin = as_user(browser, base, keys, "admin")
        wait_for_alerts(admin)
        read_by_the_panel(admin)
        held_back(browser, admin, base, keys)
        own_api(admin, fake)
        model_settings(admin, fake, keys["admin"])
        agreement(admin)
        in_spanish(admin)
    finally:
        server.terminate()
        server.wait(timeout=60)


def read_by_the_panel(p: Page) -> None:
    row = p.locator("#queue tbody tr[data-id]", has_text="blog.example")
    expect(row.locator(".headline")).to_have_text(re.compile(r"% of the requests of one group fail$"), timeout=60_000)
    capture(p, "30-queue-with-headlines", dark=True)
    open_alert(p, "blog.example")
    brief = p.locator("#brief")
    expect(brief.locator(".brief-verdict")).to_contain_text("Attack")
    expect(brief.locator(".source")).to_contain_text("Written by")
    expect(brief.locator(".source")).to_contain_text("Figures checked against the data")
    assert "987654" not in p.content(), "a figure that is not in the data has reached the page"
    reviews = brief.locator(".reviews details")
    expect(reviews).to_have_count(3)
    expect(brief.locator(".reviews-head")).to_contain_text("3 of 3 reviewers say it is an attack")
    reviews.first.locator("summary").click()
    expect(reviews.first.locator(".rest")).to_contain_text("A second reason")
    expect(p.locator(".section:not(.rec) .measures")).to_contain_text("History compared")
    expect(p.locator("section", has=p.locator("#s-history"))).to_contain_text("Reviewed by OAW")
    capture(p, "31-alert-with-panel", dark=True)
    # by hand, from beginning to end
    p.locator("#reason").fill("Confirmed with the client.")
    p.locator("#do-approve").click()
    message(p, "Rule approved")


def held_back(browser: Browser, admin: Page, base: str, keys: dict[str, str]) -> None:
    """The panel advises against the rule: whoever approves it cannot create it, and another person can."""
    ana, marc = (as_user(browser, base, keys, who) for who in ("ana", "marc"))
    pid = open_alert(ana, "shop.example")
    expect(ana.locator(".decision .notice.is-bad")).to_contain_text("The panel advises against this rule")
    expect(ana.locator("#do-create")).to_have_attribute("aria-disabled", "true")
    expect(ana.locator(".decision")).to_contain_text("one person has to approve it and another one create it")
    capture(ana, "32-advised-against", dark=True)
    ana.locator("#reason").fill("It is an attack: the client has confirmed it.")
    ana.locator("#do-approve").click()
    message(ana, "Rule approved")
    expect(ana.locator("#do-create")).to_have_attribute("aria-disabled", "true")
    expect(ana.locator(".decision")).to_contain_text("another one create it")
    go(marc, f"alert/{pid}")
    marc.locator("#reason").fill("Checked with Ana.")
    expect(marc.locator("#do-create")).not_to_have_attribute("aria-disabled", "true")
    marc.locator("#do-create").click()
    marc.get_by_role("dialog").get_by_role("button", name="Create the rule").click()
    message(marc, "Rule created in the WAF")
    expect(marc.locator("section", has=marc.locator("#s-history"))).to_contain_text("by ana")
    open_alert(marc, "customers.example")
    marc.get_by_role("button", name="Legitimate traffic", exact=True).click()
    marc.get_by_role("dialog").get_by_label("Reason").fill("The load test of the client.")
    marc.get_by_role("button", name="Close as legitimate").click()
    message(marc, "closed as legitimate")
    ana.context.close()
    marc.context.close()


def own_api(p: Page, fake: str) -> None:
    """A service that reads its logs from the API of F5 Distributed Cloud, which is imitated."""
    client_page(p, "Globex")
    p.get_by_role("button", name="Add a connection").click()
    p.get_by_label("Connection identifier").fill("f5")
    p.get_by_label(exactly("Type")).select_option("f5_xc")
    p.get_by_label(exactly("Address (URL)")).fill(fake)
    p.get_by_label(exactly("API token")).fill("a-token-for-f5")
    p.get_by_role("button", name="Add connection", exact=True).click()
    message(p, "Connection f5 added")
    p.get_by_role("link", name="Add a service").click()
    p.get_by_label(exactly("Product")).select_option("f5_xc")
    p.get_by_role("radio", name="From the WAF's own API").check()
    expect(p.locator(".segment")).to_contain_text("Not tried against F5")
    p.get_by_label(exactly("ID")).fill("portal")
    p.get_by_label(exactly("Domain")).fill("portal.example")
    source = p.get_by_role("group", name="Log source")
    expect(source.get_by_label(exactly("Query"))).to_have_count(0)
    space = source.get_by_label(exactly("Namespace"))
    expect(p.locator(f"datalist#{space.get_attribute('list')} option")).to_have_count(2)
    space.fill("production")
    space.press("Tab")
    balancer = source.get_by_label(exactly("HTTP load balancer"))
    expect(p.locator(f"datalist#{balancer.get_attribute('list')} option")).to_have_count(1)
    balancer.fill("www-lb")
    p.get_by_role("button", name="Test", exact=True).click()
    expect(p.get_by_text("Reading OK")).to_be_visible()
    capture(p, "33-service-from-the-api", dark=True)
    p.get_by_role("button", name="Add service").click()
    message(p, "Service portal added")
    unfold(p, "portal.example")
    expect(p.locator("tbody[data-part='svc:portal']")).to_contain_text("WAF API")
    capture(p, "34-client-with-api")


def confirm_with_password(p: Page, password: str) -> None:
    """What changes the models asks for the password again."""
    dialog = p.get_by_role("dialog")
    dialog.get_by_label("Current password").fill(password)
    dialog.get_by_role("button", name="Confirm", exact=True).click()


def model_settings(p: Page, fake: str, password: str) -> None:
    scope(p, "All clients")
    sees(p, "Models")
    expect(p.locator("tbody[data-part='model:one']")).to_contain_text("server file")
    p.get_by_role("button", name="Add a connection").click()
    p.get_by_label("Connection name").fill("own")
    p.get_by_label("Provider").select_option("openrouter")
    expect(p.get_by_text("vendor/model")).to_be_visible()
    p.get_by_label("Provider").select_option("openai_compatible")
    expect(p.get_by_text("Any service that answers /chat/completions")).to_be_visible()
    capture(p, "35-model-connection")
    p.get_by_label(exactly("Base URL")).fill(fake + "/v1")
    p.get_by_label(exactly("API key")).fill("a-key-for-the-models")
    p.get_by_role("button", name="Add connection", exact=True).click()
    confirm_with_password(p, password)
    message(p, "Connection own added")
    p.get_by_role("button", name="Test the connection own").click()
    expect(p.locator("tbody[data-part='model:own']")).to_contain_text("400 models")
    # the model is typed, with hundreds of suggestions, and may be one that is not in the list
    p.locator("#agent-writer-connection").select_option("own")
    p.get_by_role("button", name="Save changes").click()
    expect(p.locator("#agent-writer-model")).to_have_attribute("aria-invalid", "true")
    expect(p.locator("#agent-writer-names option")).to_have_count(400)
    p.locator("#agent-writer-model").fill("vendor-x/not-in-the-list:free")
    p.locator("#agent-rule-connection").select_option("")
    expect(p.locator("#agent-rule-model")).to_be_disabled()
    p.get_by_role("button", name="Save changes").click()
    confirm_with_password(p, password)
    message(p, "Agents saved")
    expect(p.locator("#agent-writer-model")).to_have_value("vendor-x/not-in-the-list:free")
    p.get_by_role("radio", name="Single model").check()
    expect(p.locator("#agent-rule-connection")).not_to_have_value("")
    capture(p, "36-models", dark=True)
    p.get_by_role("button", name="Discard changes").click()
    expect(p.locator("#agent-rule-connection")).to_have_value("")
    p.get_by_role("button", name="Use the server file again").click()
    confirm_with_password(p, password)
    message(p, "Agents saved")
    expect(p.locator("#agent-rule-connection")).to_have_value("one")
    assert "a-key-for-the-models" not in p.content()


def agreement(p: Page) -> None:
    """What people decided against what each reviewer had said."""
    sees(p, "Metrics")
    table = p.get_by_role("table", name="Review panel against analyst decisions")
    # two approved and one closed as legitimate; on the last two the advocate said the opposite
    expect(table.get_by_role("row", name="Traffic analyst")).to_contain_text("2 of 3")
    expect(table.get_by_role("row", name="Customer advocate")).to_contain_text("1 of 3")
    capture(p, "37-metrics-with-reviewers", dark=True)
    scope(p, "ACME")
    sees(p, "Metrics")
    expect(table).to_contain_text("Weight")
    scope(p, "All clients")
    sees(p, "Audit log")
    decisions = p.get_by_role("table", name="Decisions on alerts")
    expect(decisions).to_contain_text("advises against the rule")
    p.get_by_role("tab", name="Administration changes").click()
    changes = p.get_by_role("table", name="Administration changes")
    expect(changes).to_contain_text("own")
    capture(p, "38-audit-with-models")


def in_spanish(p: Page) -> None:
    p.locator("#language").select_option("es")
    expect(p.locator("html")).to_have_attribute("lang", "es")
    for screen in (
        "overview",
        "queue",
        "summary",
        "models",
        "users",
        "audit",
        "password",
        "new-client",
        "service/globex",
        "tenants/globex",
    ):
        go(p, screen)
        capture(p, "39-es-" + screen.replace("/", "-"))
    go(p, "queue")
    p.locator("#f-status").select_option("")
    p.wait_for_timeout(500)
    p.locator("#queue tbody tr[data-id]", has_text="shop.example").first.locator(".c-service a").click()
    expect(p.locator("#brief .reviews details")).to_have_count(3)
    capture(p, "39-es-alert")


def finish(acme: str) -> None:
    expected_windows = {
        (401, "/api/session"),
        (401, "/api/login"),
        (422, "/api/my-password"),
        (422, "/api/models/connections"),  # the change asks for the password before it is made
        (422, "/api/models/agents"),  # the same, and an agent left without its model
        (422, "/api/mail-server"),  # as for the models: the password is asked for first
        (422, "/api/mail-server/remove"),
        (502, "/api/tenants/initech/connections/siem/test"),  # that SIEM does not exist: the connection says Failing
        (404, f"/api/proposals/{acme}"),
    }
    odd = [r for r in RESPONSES if r not in expected_windows]
    widths = [a for a in WIDTHS if a[1] > NARROW["width"]]
    print("overflows at 390 px:", widths or "none", f"({len(WIDTHS)} screens measured)")
    assert not ERRORS and not odd and not widths, (ERRORS, odd, widths)
    print("walkthrough OK")


def main() -> None:
    base, keys = read_server(sys.argv[1] if len(sys.argv) > 1 else str(TEMPORARY / "server.log"))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    only_models = len(sys.argv) > 3
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        p = None
        try:
            with_models(browser)
            if only_models:
                return finish("")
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

    finish(acme)


if __name__ == "__main__":
    main()
