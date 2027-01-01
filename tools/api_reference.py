"""Writes into docs/api.md the routes an API token can call, read from the route table of the server.

The table in the document is not kept by hand: it is whatever ``oaw.api`` says today, so the reference cannot
promise a route that tokens cannot reach, nor forget one that they can. A test compares the two.

    python tools/api_reference.py           # rewrites the block between the two marks of docs/api.md
    python tools/api_reference.py --check   # only says whether it is up to date (exit status 1 if not)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from oaw.api import Route, route_table

DOCUMENT = ROOT / "docs" / "api.md"
BEGIN, END = "<!-- routes:begin (written by tools/api_reference.py) -->", "<!-- routes:end -->"
# what each route is for, by the name of the function that serves it. One that a token can reach and is not here
# stops the build: it has to be described before it is published
PURPOSE = {
    "session": "Who the token is: owner, role, scope and the clients it sees",
    "proposal_queue": "The alert queue. Filters: `status`, `priority`, `tenant`, `assignee`, `order`, `page`, `per_page`",
    "proposal": "One alert: brief, evidence, rule, notes and history, what can be chosen when approving (`choices`) and how similar alerts of the client ended (`similar`)",
    "preview": "The rule as it would be approved with `alternative` and `waf_action`: compiled, with its effect and what approving asks for. Changes nothing",
    "decide": "Approve, reject, close as legitimate or as handled elsewhere, mark applied or withdrawn by hand. Never `apply`. Approving takes `alternative`, `waf_action` and `confirm_shared_network`, all optional",
    "assign": "Assign the alert to a person, or to nobody with `null`",
    "note": "Add a note to the alert",
    "known": "Record who it was as a known actor (30 days at most) and close the alert as legitimate traffic",
    "actors": "The known actors of a service",
    "add_actor": "Add a known actor to a service, for 30 days at most",
    "remove_actor": "Remove a known actor",
    "deployments": "The open deployment windows of a service",
    "open_deployment": "Open a deployment window of 24 hours at most: the service raises no alerts meanwhile",
    "close_deployment": "End a deployment window",
    "overview": "Per client: pending alerts by priority, services watched and rules in a WAF",
    "metrics": "Alerts by status and time to decide. Filters: `tenant`, `since`",
    "report": "CSV of the alerts of a period with who decided. Filters: `tenant`, `since`",
    "tenants": "The clients the owner sees, with their services and their health",
    "audit": "The decision log. Filters: `tenant`, `since`, `page`, `per_page`",
}
# the name of what goes in each variable part of an address, by the piece that comes before it
_NAMES = {"proposals": "id", "tenants": "tenant", "services": "service", "actors": "actor", "deployments": "deployment"}


def address(route: Route) -> str:
    """``/api/proposals/([^/]+)/note`` as ``/api/proposals/{id}/note``."""
    text = re.sub(r"/([a-z-]+)/\(\[\^/\]\+\)", lambda m: f"/{m[1]}/{{{_NAMES[m[1]]}}}", route.pattern.pattern)
    if re.search(r"[()\[\]\\^$+*?]", text):
        raise SystemExit(f"{route.pattern.pattern}: an address the reference does not know how to write")
    return text


def reference(api: Any = None) -> str:
    """The table, as Markdown. With an ``Api``, from its routes; otherwise from the ones any server would have."""
    rows = ["| Route | Token scope | What it does |", "| --- | --- | --- |"]
    for route in api.paths if api is not None else route_table():
        if not route.token:
            continue
        name = route.func.__name__
        if name not in PURPOSE:
            raise SystemExit(
                f"{route.method} {route.pattern.pattern}: describe it in PURPOSE of tools/api_reference.py"
            )
        rows.append(f"| `{route.method} {address(route)}` | {route.token} | {PURPOSE[name]} |")
    return "\n".join(rows)


def main(argv: list[str]) -> int:
    text = DOCUMENT.read_text(encoding="utf-8")
    start, end = text.index(BEGIN), text.index(END)
    new = f"{text[:start]}{BEGIN}\n{reference()}\n{text[end:]}"
    if "--check" in argv:
        if new != text:
            print("docs/api.md is not up to date: run python tools/api_reference.py", file=sys.stderr)
            return 1
        return 0
    DOCUMENT.write_text(new, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
