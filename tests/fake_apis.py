"""What the walkthroughs find outside the program: one local HTTP server with the shape of an API compatible with OpenAI
(hundreds of models called ``vendor/name``) and the one of F5 Distributed Cloud. Only the standard library.

The reviewers reject any rule with a client fingerprint, which in the demo is the one of shop.example, and support the
others. No model and no product takes part.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MODELS = [f"vendor-{i % 20}/model-{i}" for i in range(400)]
MARKS = {"advocate of the customers": "advocate", "You are a WAF engineer": "rule", "handing a case over": "writer"}


def answer(system: str, given: dict[str, Any]) -> dict[str, Any]:
    role = next((r for text, r in MARKS.items() if text in system), "traffic")
    facts = given.get("alert", given)
    rule = facts.get("rule") or {}
    against = any(c["field"] == "client fingerprint" for c in rule.get("conditions", ()))
    failed = facts["measurements"].get("pct_4xx", 0)
    if role != "writer":
        benign = against and role != "traffic"
        return {
            "verdict": "benign" if benign else "attack", "confidence": "medium",
            "rule_ok": ("no" if against else "yes") if rule else "n/a",
            "reasons": ["It could be a new version of an app." if benign else f"{failed}% of the requests fail.",
                        "A second reason, without figures."],
        }  # fmt: skip
    about_rule = (
        {"rule_rationale": f"It covers {rule['coverage_pct']}% of the excess.", "impact": "Hardly anybody else."}
        if rule
        else {"no_rule_note": "No combination is safe."}
    )
    return {
        "verdict": given["panel"]["verdict"], "headline": f"{failed}% of the requests of one group fail",
        # the second sentence has a figure that nobody gave: the server has to take it out
        "what_changed": f"One group fails {failed}% of the time. It has already cost 987654 euros.",
        "evidence": [{"side": "for", "weight": "strong", "point": f"{failed}% of them fail."},
                     {"side": "against", "weight": "weak", "point": "It may be a test."}],
        "innocent_explanations": [{"hypothesis": "A test of the client.", "likelihood": "possible",
                                   "assessment": "The client would know."}],
        **about_rule, "before_approving": ["Ask the client whether a test was planned."], "if_ignored": "It goes on.",
    }  # fmt: skip


class Fake(BaseHTTPRequestHandler):
    def _all(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        status, r = 200, dict[str, Any]()
        if self.path == "/v1/models":
            r = {"data": [{"id": m} for m in MODELS]}
        elif self.path == "/v1/chat/completions":
            system, user = (m["content"] for m in body["messages"])
            said = {"ok": True} if user == "ping" else answer(system, json.loads(user))
            r = {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(said)}}]}
        elif self.path == "/api/web/namespaces":
            r = {"items": [{"name": "production"}, {"name": "staging"}]}
        elif self.path.endswith("/http_loadbalancers"):
            r = {"items": [{"name": "www-lb"}]}
        elif self.path.endswith("/access_logs"):
            record = {"time": body["start_time"], "src_ip": "192.0.2.7", "as_number": 64500, "user_agent": "Chrome/140",
                      "method": "GET", "req_path": "/", "rsp_code": 200, "ja4_tls_fingerprint": ""}  # fmt: skip
            r = {"logs": [json.dumps(record)] * 25}
        else:
            status = 404
        data = json.dumps(r).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _all

    def log_message(self, *a: Any) -> None: ...


def start() -> str:
    """Its address. It ends with the process."""
    fake = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=fake.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{fake.server_address[1]}"
