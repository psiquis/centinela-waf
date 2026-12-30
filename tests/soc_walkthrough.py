"""Walkthrough of the SOC console in a real browser. pytest does not run it.

Usage, from the root of the repository (it needs Playwright for Python and Chromium):

    .venv/bin/centinela server --demo --listen 127.0.0.1:8791 > /tmp/soc/server.log 2>&1 &
    python3 tests/soc_walkthrough.py /tmp/soc/server.log /tmp/soc

The first argument is the output of the server, where the address and the passwords come from; the second,
the folder for the screenshots. It needs a freshly started server. It fails if the browser logs an error or
a CSP violation, if there is an unexpected error response or if something overflows at 390 px.
"""

from __future__ import annotations

import re
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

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


def capture(p: Page, name: str, *, dark: bool = False) -> None:
    """At 1440 and 390 px. Fails if an error is on screen and notes the width at 390."""
    error = p.locator("#messages .message.bad")
    assert not error.count(), f"{name}: error on screen: {error.all_inner_texts()}"
    for schema in ("light", "dark") if dark else ("light",):
        p.emulate_media(color_scheme=schema)
        suffix = "-dark" if schema == "dark" else ""
        for measurement in (WIDTH, NARROW):
            p.set_viewport_size(measurement)
            p.wait_for_timeout(150)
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
    expect(p.get_by_role("heading", name="Alert queue")).to_be_visible()


def log_out(p: Page) -> None:
    p.get_by_role("button", name="Log out").click()
    expect(p.get_by_role("heading", name="Log in")).to_be_visible()


def sees(p: Page, screen: str) -> None:
    p.get_by_role("navigation").get_by_role("link", name=screen).click()
    # until the new screen arrives the previous one is still shown, with its own filters
    title = "Alert queue" if screen == "Queue" else screen
    expect(p.get_by_role("heading", level=1, name=title, exact=True)).to_be_visible()


def without_errors(p: Page) -> None:
    expect(p.locator("#messages .message.bad")).to_have_count(0)


def message(p: Page, text: str) -> None:
    expect(p.locator("#messages")).to_contain_text(text)


def wait_for_alerts(p: Page) -> None:
    end = time.time() + 180
    while time.time() < end:
        tenants = set(p.locator("#queue tbody td[data-t=Client]").all_inner_texts())
        if {"ACME", "Globex"} <= tenants and p.locator("#queue tbody tr", has_text="shop.example").count():
            return
        sees(p, "Clients")
        p.wait_for_timeout(2000)
        sees(p, "Queue")
        p.wait_for_selector("#f-status")
    raise AssertionError("the alerts of the demo have not arrived")


def administers(p: Page, keys: dict[str, str]) -> str:
    log_in(p, "admin", keys["admin"])
    wait_for_alerts(p)

    sees(p, "Clients")
    expect(p.get_by_role("heading", name="Globex")).to_be_visible()
    capture(p, "03-clients")
    p.get_by_role("button", name="Register a client").click()
    p.get_by_label("Client name").fill("Initech Ibérica")
    expect(p.get_by_label("Identifier", exact=True)).to_have_value("initech-iberica")
    p.get_by_label("Identifier", exact=True).fill("initech")
    p.get_by_label("Contact").fill("soc@initech.example")
    capture(p, "04-client-new")
    p.get_by_role("button", name="Register the client").click()
    message(p, "Next step")
    capture(p, "05-client-empty")

    for ident, kind, secret in (("cloudflare", "cloudflare", "demo"), ("siem", "splunk", "test-token")):
        p.get_by_role("button", name="Add a connection").click()
        p.get_by_label("Connection identifier").fill(ident)
        p.get_by_label("Type", exact=True).select_option(kind)
        if kind == "splunk":
            p.get_by_label("Address (URL)", exact=True).fill("https://siem.example.invalid:8089")
        p.get_by_label("API token" if kind == "cloudflare" else "Token", exact=True).fill(secret)
        p.get_by_role("button", name="Add connection", exact=True).click()
        message(p, f"Connection {ident} added")
    p.get_by_role("button", name="Test the connection cloudflare").click()
    expect(p.get_by_text("Connection OK")).to_be_visible()

    # editing without typing the secret again, because the destination does not change
    p.get_by_role("button", name="Edit cloudflare").click()
    p.get_by_role("button", name="Save connection").click()
    message(p, "Connection cloudflare saved")

    # Akamai, with the logs in Splunk
    p.get_by_role("button", name="Add a service").click()
    p.get_by_label("Service identifier").fill("portal")
    p.get_by_label("WAF", exact=True).select_option("akamai")
    p.get_by_label("Connection the logs come from").select_option("siem")
    p.get_by_label("Domain", exact=True).fill("portal.initech.example")
    p.get_by_label("Index", exact=True).fill("waf")
    expect(p.get_by_label("Query", exact=True)).to_have_value(re.compile('index=waf reqHost="portal.initech.example"'))
    expect(p.get_by_text("Not verified against the product")).to_be_visible()
    p.get_by_label("Field format").select_option("cloudflare")
    expect(p.get_by_label("Query", exact=True)).to_have_value(
        re.compile('index=waf ClientRequestHost="portal.initech.example"')
    )
    p.get_by_label("Sensitive paths").fill("/login, /api/payment")
    p.get_by_label("Exceptions").fill("asn=64500 path=/api/health")
    capture(p, "06-service-akamai")
    p.get_by_role("button", name="Add service").click()
    message(p, "Service portal added")

    # Cloudflare, with the simulated account
    p.get_by_role("button", name="Add a service").click()
    p.get_by_label("Service identifier").fill("shop")
    p.get_by_label("Connection the logs come from").select_option("cloudflare")
    p.get_by_role("button", name="Find domains in Cloudflare").click()
    p.get_by_role("radio", name=re.compile("shop.example")).check()
    p.get_by_label("Sensitive paths").fill("/login")
    p.get_by_role("button", name="Test reading").click()
    expect(p.get_by_text("Reading OK")).to_be_visible()
    capture(p, "07-service-cloudflare")
    p.get_by_role("button", name="Add service").click()
    message(p, "Service shop added")

    p.get_by_role("checkbox", name="Notify through Slack").check()
    slack = p.get_by_role("group", name="Slack")
    slack.get_by_label("Channel address (URL)").fill("https://hooks.example.invalid/T0/hook-secret")
    p.get_by_role("button", name="Save notifications").click()
    message(p, "Notifications saved")
    # without typing the address again, it is kept
    p.get_by_role("button", name="Save notifications").click()
    message(p, "Notifications saved")
    assert "hook-secret" not in p.content() and "test-token" not in p.content()

    p.get_by_role("button", name="Edit portal").click()
    expect(p.get_by_label("Exceptions")).to_have_value("asn=64500 path=/api/health")
    p.get_by_label("How often it is analyzed").select_option("15")
    p.get_by_role("button", name="Save service").click()
    message(p, "Service portal saved")
    p.wait_for_timeout(3000)
    p.get_by_role("button", name="Refresh").click()
    capture(p, "08-client-full")
    p.get_by_role("button", name="Remove the service portal").click()
    capture(p, "09-confirm-removal")
    p.get_by_role("dialog").get_by_role("button", name="Remove", exact=True).click()
    message(p, "Removed the service portal")
    p.get_by_role("button", name="Reactivate the service portal").click()
    message(p, "Reactivated the service portal")

    p.get_by_role("button", name="Known actors of shop").click()
    zone = p.get_by_role("region", name="Known actors of shop")
    zone.get_by_label("Network (ASN)").fill("64600")
    zone.get_by_label("Who it is").fill("Billing integration")
    zone.get_by_role("button", name="Add actor").click()
    message(p, "Actor recorded")
    capture(p, "09b-actors")
    zone.get_by_role("button", name="Remove", exact=True).click()
    expect(zone).to_contain_text("None")
    p.get_by_role("button", name="Deployments of shop").click()
    zone = p.get_by_role("region", name="Deployments of shop")
    zone.get_by_label("What is being deployed").fill("New version of the app")
    zone.get_by_role("button", name="Announce deployment").click()
    message(p, "Deployment recorded")
    zone.get_by_role("button", name="Remove", exact=True).click()
    expect(zone).to_contain_text("No deployment in progress")

    sees(p, "Users")
    p.get_by_role("button", name="Create a user").click()
    p.get_by_label("User name").fill("marta")
    p.get_by_label("Initial password", exact=True).fill("a long initial password")
    p.get_by_role("checkbox", name="Initech Ibérica").check()
    capture(p, "10-user-new")
    p.get_by_role("button", name="Create user", exact=True).click()
    message(p, "User marta created")
    p.get_by_role("button", name="Edit marta").click()
    p.get_by_label("Role", exact=True).select_option("read-only")
    capture(p, "11-users")
    p.get_by_role("button", name="Save user").click()
    message(p, "User marta saved")

    p.get_by_role("button", name="Remove the user marta").click()
    p.get_by_role("dialog").get_by_role("button", name="Remove", exact=True).click()
    message(p, "Removed the user marta")
    p.get_by_role("button", name="Reactivate the user marta").click()
    message(p, "Reactivated the user marta")

    sees(p, "Summary")
    expect(p.get_by_role("table", name="Alerts by client")).to_contain_text("ACME")
    capture(p, "11b-summary")
    with p.expect_download() as downloaded:
        p.get_by_role("link", name="Download the report (CSV)").click()
    assert downloaded.value.suggested_filename.endswith(".csv"), downloaded.value.suggested_filename

    sees(p, "Audit log")
    expect(p.get_by_role("table", name="Administration changes")).to_contain_text("marta")
    capture(p, "12-audit-admin")

    sees(p, "Queue")
    p.get_by_label("Client", exact=True).select_option("globex")
    expect(p.locator("#queue tbody tr").first).to_contain_text("Globex")
    p.locator("#queue tbody th a").first.click()
    expect(p.get_by_role("heading", name="Decision")).to_be_visible()
    expect(p.get_by_role("button", name="Approve and create in the WAF")).to_have_count(0)
    capture(p, "13-detail-aws")
    with p.expect_download() as downloaded:
        p.get_by_role("button", name="Download as a file").click()
    assert downloaded.value.suggested_filename.endswith("-aws.json"), downloaded.value.suggested_filename
    p.get_by_role("button", name="Copy the rule").click()
    message(p, "Rule copied")
    foreign = p.url.split("#alert/")[1]
    log_out(p)
    return foreign


def analyze(p: Page, keys: dict[str, str]) -> str:
    log_in(p, "ana", keys["ana"])
    expect(p.get_by_role("navigation").get_by_role("link", name="Users")).to_have_count(0)
    p.get_by_label("Client", exact=True).select_option("acme")
    p.get_by_label("Priority", exact=True).select_option("3")
    p.wait_for_timeout(500)
    capture(p, "14-queue-filtered")
    without_errors(p)
    p.get_by_label("Priority", exact=True).select_option("")
    row = p.locator("#queue tbody tr", has_text="shop.example")
    expect(row.first).to_be_visible()
    expect(p.locator("#queue tbody td[data-t=Client]").filter(has_text="Globex")).to_have_count(0)
    capture(p, "02-queue", dark=True)

    # the age of every alert and the search box, which filters without asking the server
    expect(p.locator("#queue [data-created]").first).to_have_text(re.compile("(^just now| ago)$"))
    total = p.locator("#queue tbody tr").count()
    p.get_by_label("Search domain or client").fill("SHOP")
    expect(p.locator("#queue tbody tr:visible").first).to_contain_text("shop.example")
    for text in p.locator("#queue tbody tr:visible").all_inner_texts():
        assert "shop.example" in text, text
    p.get_by_label("Search domain or client").fill("nothing-like-this")
    expect(p.get_by_text("matches the search")).to_be_visible()
    expect(p.locator("#queue tbody tr:visible")).to_have_count(0)
    p.get_by_label("Search domain or client").fill("")
    expect(p.locator("#queue tbody tr:visible")).to_have_count(total)

    # the keyboard: j and k move the selection, Enter opens
    p.locator("h1").click()
    p.keyboard.press("j")
    p.keyboard.press("k")
    chosen = p.locator("#queue tr.selected")
    expect(chosen).to_have_count(1)
    first = chosen.get_attribute("data-id")
    expect(p).to_have_title(re.compile(r"^\(\d+\) Queue"))
    # the refresh neither loses the selected row nor redraws if nothing has changed
    p.evaluate("document.querySelector('#queue tbody tr').dataset.mark = '1'")
    p.wait_for_timeout(16_000)
    assert p.locator("#queue tr.selected").get_attribute("data-id") == first
    expect(p.locator("#queue tr[data-mark]")).to_have_count(1)
    p.keyboard.press("Enter")
    expect(p.get_by_role("heading", name="Decision")).to_be_visible()
    p.get_by_role("link", name="Back to the queue").click()
    expect(p.locator(f"#queue tr[data-id='{first}'] a")).to_be_focused()

    row.first.locator("a").click()
    pid = p.url.split("#alert/")[1]
    another_in_parallel(p, keys, pid)
    p.get_by_role("button", name="Take it").click()
    message(p, "Alert assigned to ana")
    p.get_by_label("New note").fill("Checking with the client <b>before</b> closing.")
    p.get_by_role("button", name="Add note").click()
    message(p, "Note added")
    expect(p.get_by_text("<b>before</b>")).to_be_visible()
    p.get_by_label("Reason", exact=True).fill("An obvious scanner.")
    capture(p, "15-detail-cloudflare", dark=True)
    p.get_by_role("button", name="Approve and create in the WAF").click()
    expect(p.get_by_role("dialog")).to_be_visible()
    p.screenshot(path=OUTPUT / "16-confirm-create-1440.png")
    p.get_by_role("button", name="Cancel").click()
    p.get_by_role("button", name="Approve and create in the WAF").click()
    p.get_by_role("button", name="Create the rule").click()
    message(p, "Rule created in the WAF")
    capture(p, "17-detail-approved")

    sees(p, "Queue")
    p.get_by_label("Status").select_option("pending")
    p.wait_for_timeout(500)
    if p.locator("#queue tbody tr").count():
        p.locator("#queue tbody th a").first.click()
        p.get_by_role("button", name="It is legitimate traffic").click()
        expect(p.get_by_role("dialog")).to_be_visible()
        p.get_by_role("button", name="Close as legitimate").click()  # not sent without a reason
        expect(p.get_by_role("dialog")).to_be_visible()
        p.get_by_role("dialog").get_by_label("Reason", exact=True).fill("It is the nightly backup of the client.")
        capture_dialog = OUTPUT / "18-confirm-close-390.png"
        p.set_viewport_size(NARROW)
        p.screenshot(path=capture_dialog)
        p.set_viewport_size(WIDTH)
        p.get_by_role("button", name="Close as legitimate").click()
        message(p, "closed as legitimate traffic")
    sees(p, "Queue")
    p.get_by_label("Status").select_option("expired")
    expect(p.get_by_text("No alerts with these filters")).to_be_visible()
    capture(p, "19-queue-empty")
    sees(p, "Audit log")
    expect(p.get_by_role("heading", name="Administration changes")).to_have_count(0)
    capture(p, "20-audit-analyst")
    p.get_by_role("link", name="Change my password").click()
    p.get_by_label("Current password").fill("this is not the one of ana")
    p.get_by_label("New password", exact=True).fill("the new password of ana")
    p.get_by_label("Repeat the new password").fill("the new password of ana")
    p.get_by_role("button", name="Change the password").click()
    message(p, "current password is not correct")
    p.get_by_label("Current password").fill(keys["ana"])
    p.get_by_role("button", name="Change the password").click()
    message(p, "Password changed")
    capture(p, "21-my-password")
    log_out(p)
    return pid


def another_in_parallel(p: Page, keys: dict[str, str], pid: str) -> None:
    """The administrator takes the alert while the analyst is typing: she is told and nothing is erased."""
    p.get_by_label("Reason", exact=True).fill("half typed")
    p.get_by_label("New note").fill("draft of a note")
    p.get_by_label("New note").focus()
    base = p.url.split("#")[0]
    another = p.context.browser.new_context()
    hdr = {"X-Centinela": "1"}
    assert another.request.post(base + "api/login", data={"user": "admin", "password": keys["admin"]}, headers=hdr).ok
    assert another.request.post(base + f"api/proposals/{pid}/assign", data={"user": "admin"}, headers=hdr).ok
    expect(p.locator("#messages")).to_contain_text("admin assigned this alert to admin", timeout=25_000)
    expect(p.get_by_label("Reason", exact=True)).to_have_value("half typed")
    expect(p.get_by_label("New note")).to_have_value("draft of a note")
    expect(p.get_by_label("New note")).to_be_focused()
    another.close()


def query(p: Page, keys: dict[str, str], of_acme: str) -> None:
    log_in(p, "lucia", keys["lucia"])
    p.get_by_label("Status").select_option("")
    p.wait_for_timeout(500)
    assert set(p.locator("#queue tbody td[data-t=Client]").all_inner_texts()) == {"Globex"}
    p.locator("#queue tbody th a").first.click()
    expect(p.get_by_text("read-only on this client")).to_be_visible()
    for name in (
        "Approve",
        "It is legitimate",
        "handled elsewhere",
        "known actor",
        "Take it",
        "Add note",
    ):
        expect(p.get_by_role("button", name=re.compile(name))).to_have_count(0)
    capture(p, "22-detail-read-only")
    p.evaluate("id => { location.hash = 'alert/' + id }", of_acme)
    expect(p.get_by_text("It does not exist or you do not have access")).to_be_visible()
    sees(p, "Clients")
    expect(p.get_by_role("heading", name="Globex")).to_be_visible()
    expect(p.get_by_role("heading", name="ACME")).to_have_count(0)
    expect(p.get_by_role("button", name="Register a client")).to_have_count(0)
    capture(p, "23-clients-read-only")
    p.get_by_role("link", name="Open Globex").click()
    expect(p.get_by_role("heading", name="Services")).to_be_visible()
    capture(p, "24-client-read-only")
    # the session is closed underneath: any 401 goes back to the login page
    p.context.clear_cookies()
    p.get_by_role("navigation").get_by_role("link", name="Queue").click()
    expect(p.get_by_text("The session has ended")).to_be_visible()


def main() -> None:
    base, keys = read_server(sys.argv[1] if len(sys.argv) > 1 else str(TEMPORARY / "server.log"))
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        context = browser.new_context(viewport=WIDTH, locale="en-US", accept_downloads=True)
        context.grant_permissions(["clipboard-read", "clipboard-write"], origin=base)
        context.add_init_script(
            "document.addEventListener('securitypolicyviolation',"
            " e => console.error('CSP: ' + e.violatedDirective + ' ' + e.sourceFile + ':' + e.lineNumber))"
        )
        p = context.new_page()
        p.set_default_timeout(20_000)
        # error codes of the server are checked apart: the browser logs them as "Failed to load"
        p.on("console", lambda m: m.type in ("error", "warning") and not m.text.startswith("Failed to load resource")
             and ERRORS.append(m.text))  # fmt: skip
        p.on("pageerror", lambda e: ERRORS.append(str(e)))
        p.on("response", lambda r: r.status >= 400 and RESPONSES.append((r.status, r.url.removeprefix(base))))
        try:
            p.goto(base + "/")
            expect(p.get_by_role("heading", name="Log in")).to_be_visible()
            capture(p, "01-login")
            p.get_by_label("User").fill("admin")
            p.get_by_label("Password").fill("this is not the one")
            p.get_by_label("Password").press("Enter")
            expect(p.get_by_text("Wrong user or password.")).to_be_visible()
            p.get_by_label("User").focus()
            globex = administers(p, keys)
            acme = analyze(p, keys)
            assert globex != acme
            query(p, keys, acme)
        except BaseException:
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
        (404, f"/api/proposals/{acme}"),
    }
    odd = [r for r in RESPONSES if r not in expected_windows]
    widths = [a for a in WIDTHS if a[1] > NARROW["width"]]
    print("overflows at 390 px:", widths or "none", f"({len(WIDTHS)} screens measured)")
    assert not ERRORS and not odd and not widths, (ERRORS, odd, widths)
    print("walkthrough OK")


if __name__ == "__main__":
    main()
