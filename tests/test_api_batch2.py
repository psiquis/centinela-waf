"""The newer API routes: what they do and who may. And the forwarding of the audit log."""

from __future__ import annotations

import csv
import io
import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from centinela.config import parse_config
from centinela.errors import CentinelaError
from centinela.forwarding import Forwarder
from centinela.model import Rule
from centinela.service import Centinela
from centinela.store import Store
from tests.conftest import Server
from tests.test_server import DATA, SetupSession, de, demo  # noqa: F401 - "demo" is a fixture

SOON = (datetime.now(UTC) + timedelta(days=30)).strftime("%Y-%m-%d")
ACTORS, DEPLOYMENTS = "/api/tenants/acme/services/shop/actors", "/api/tenants/acme/services/shop/deployments"


def alert(m: SetupSession, service: str = "acme/shop", rule: Any = None, **more: Any) -> str:
    db = m.db()
    try:
        tenant = service.partition("/")[0]
        data = {**DATA, **more.pop("data", {})}
        r = Rule.of(rule) if rule else None
        return db.create_proposal(service, 600, "alert_without_rule", "f", r, data, tenant=tenant, **more)
    finally:
        db.close()


def test_actors_with_roles_and_tenants(demo: SetupSession) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    for bad_value in ({"ua": "Chrome/", "note": "x"}, {"note": "x"}, {"asn": 1, "note": "x", "expires": "2000-01-01"}):
        assert ana.post(ACTORS, bad_value)[0] == 422, bad_value
    assert ana.post(ACTORS, {"asn": 64600, "note": "for ever"})[0] == 422
    status_code, r = ana.post(ACTORS, {"asn": 64600, "note": "partner integration", "expires": SOON})
    assert status_code == 200
    (a,) = ana.get(ACTORS)[1]["actors"]
    assert (a["asn"], a["note"], a["person"], a["id"]) == (64600, "partner integration", "ana", r["id"])
    # lucia only sees globex; what belongs to acme does not exist for her
    assert lucia.get(ACTORS)[0] == 404 and lucia.post(ACTORS, {"asn": 1, "note": "x"})[0] == 404
    assert lucia.post(f"{ACTORS}/{r['id']}/remove")[0] == 404
    external = "/api/tenants/globex/services/blog/actors"
    assert lucia.get(external)[0] == 200 and lucia.post(external, {"asn": 1, "note": "x"})[0] == 403
    assert ana.get(external)[0] == 404
    # a service of another tenant is not reached through the address of this one, nor its actor from another service
    assert ana.get("/api/tenants/acme/services/blog/actors")[0] == 404
    assert ana.post(f"/api/tenants/acme/services/customers/actors/{r['id']}/remove")[0] == 404
    assert ana.post(f"{ACTORS}/{r['id']}/remove") == (200, {"ok": True})
    assert ana.get(ACTORS)[1]["actors"] == []
    actions = [(x["action"], x["object"]) for x in demo.nav("admin").get("/api/audit")[1]["administration"]]
    assert ("add", f"actor:acme/shop/{r['id']}") in actions
    assert ("remove", f"actor:acme/shop/{r['id']}") in actions


def test_known_actor_from_the_alert(demo: SetupSession) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    pid = alert(demo)
    assert lucia.post(f"/api/proposals/{pid}/known-actor", {"asn": 1, "note": "x"})[0] == 404
    assert ana.post(f"/api/proposals/{pid}/known-actor", {"note": "with nothing"})[0] == 422
    assert ana.get(f"/api/proposals/{pid}")[1]["status"] == "pending"
    status_code, r = ana.post(f"/api/proposals/{pid}/known-actor", {"asn": 64601, "note": "crawler", "expires": SOON})
    assert (status_code, r["status"]) == (200, "legitimate")
    assert [a["id"] for a in ana.get(ACTORS)[1]["actors"]] == [r["id"]]
    # already closed: no other actor is created
    assert ana.post(f"/api/proposals/{pid}/known-actor", {"asn": 2, "note": "x"})[0] == 422
    assert len(ana.get(ACTORS)[1]["actors"]) == 1
    ana.post(f"{ACTORS}/{r['id']}/remove")


def test_deployments(demo: SetupSession) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    assert ana.post(DEPLOYMENTS, {"hours": 500, "reason": "v2"})[0] == 422
    assert ana.post(DEPLOYMENTS, {"hours": 2, "reason": " "})[0] == 422
    assert ana.post(DEPLOYMENTS, {"hours": 2, "reason": "v2"})[0] == 200
    (d,) = ana.get(DEPLOYMENTS)[1]["deployments"]
    assert d["reason"] == "v2" and d["person"] == "ana"
    assert lucia.get(DEPLOYMENTS)[0] == 404 and lucia.post(f"{DEPLOYMENTS}/{d['id']}/end")[0] == 404
    assert ana.post(f"/api/tenants/acme/services/customers/deployments/{d['id']}/end")[0] == 404
    assert ana.post(f"{DEPLOYMENTS}/abc/end")[0] == 404
    assert ana.post(f"{DEPLOYMENTS}/{d['id']}/end") == (200, {"ok": True})
    assert ana.get(DEPLOYMENTS)[1]["deployments"] == []
    external = "/api/tenants/globex/services/blog/deployments"
    assert lucia.post(external, {"hours": 1, "reason": "x"})[0] == 403


def test_closing_statuses_and_manual_marking(demo: SetupSession) -> None:  # noqa: F811
    admin, lucia = demo.nav("admin"), demo.nav("lucia")
    pid = alert(demo, "globex/blog", {"asn": 64500})
    url = f"/api/proposals/{pid}/decide"
    assert lucia.post(url, {"action": "legitimate", "reason": "x"})[0] == 403
    assert admin.post(url, {"action": "legitimate"})[0] == 422
    assert admin.post(url, {"action": "mark_applied", "reason": "added"})[0] == 422  # not approved yet
    assert admin.post(url, {"action": "approve", "reason": "seen"})[0] == 200
    detail = admin.get(f"/api/proposals/{pid}")[1]
    assert detail["can_mark_applied"] and not detail["can_mark_withdrawn"]
    assert admin.post(url, {"action": "mark_applied", "reason": "added"})[1]["applied"] is True
    detail = admin.get(f"/api/proposals/{pid}")[1]
    assert detail["manual"] and detail["applied"] and detail["can_mark_withdrawn"]
    assert admin.post(url, {"action": "handled_elsewhere", "reason": "already in the WAF"})[0] == 200
    detail = admin.get(f"/api/proposals/{pid}")[1]
    assert detail["withdrawal_pending"] and "mark it as withdrawn" in detail["withdrawal_error"]
    assert admin.post(url, {"action": "mark_withdrawn"})[0] == 200
    detail = admin.get(f"/api/proposals/{pid}")[1]
    assert not detail["applied"] and not detail["withdrawal_pending"]
    assert detail["status"] == "handled_elsewhere"


def test_queue_filters_campaign_and_pending(demo: SetupSession) -> None:  # noqa: F811
    admin, ana = demo.nav("admin"), demo.nav("ana")
    mine = alert(demo, "acme/shop", campaign="j|1", priority=3)
    alert(demo, "globex/blog", campaign="j|1", priority=3)
    admin.post(f"/api/proposals/{mine}/assign", {"user": "ana"})
    status_code, r = ana.get("/api/queue?assignee=mine&order=recent")
    assert (
        status_code == 200
        and mine in [p["id"] for p in r["proposals"]]
        and all(p["assignee"] == "ana" for p in r["proposals"])
    )
    assert all(p["assignee"] is None for p in ana.get("/api/queue?assignee=nobody")[1]["proposals"])
    old_ones = admin.get("/api/queue?order=age")[1]["proposals"]
    assert [p["window_start"] for p in old_ones] == sorted(p["window_start"] for p in old_ones)
    assert ana.get("/api/queue?order=random")[0] == 400 and ana.get("/api/queue?assignee=other")[0] == 400
    # "also in N" only counts what each one can see
    assert next(p for p in admin.get("/api/queue")[1]["proposals"] if p["id"] == mine)["also_in"] == 1
    assert ana.get(f"/api/proposals/{mine}")[1]["also_in"] == 0
    r = ana.get("/api/queue?status=legitimate")[1]
    assert r["pending_count"] == ana.get("/api/queue?status=pending")[1]["total"]


def test_siem_query_and_export(demo: SetupSession) -> None:  # noqa: F811
    ana, lucia = demo.nav("ana"), demo.nav("lucia")
    pid = alert(demo, rule={"asn": 64500})
    assert ana.get(f"/api/proposals/{pid}")[1]["siem_query"] == ""  # analytics have no query
    assert ana.post(f"/api/proposals/{pid}/download", {"mode": "copy"}) == (200, {"ok": True})
    assert ana.post(f"/api/proposals/{pid}/download", {"mode": "other"})[0] == 422
    assert lucia.post(f"/api/proposals/{pid}/download", {"mode": "copy"})[0] == 404
    actions = demo.nav("admin").get("/api/audit")[1]["administration"]
    assert any(x["action"] == "export" and x["object"] == f"rule:acme/shop/{pid}" for x in actions)
    assert any(x["action"] == "login" and x["user"] == "ana" for x in actions)


def test_metrics_and_report_by_tenant(demo: SetupSession) -> None:  # noqa: F811
    admin, ana, lucia = demo.nav("admin"), demo.nav("ana"), demo.nav("lucia")
    pid = alert(demo, rule={"asn": 64500})
    ana.post(f"/api/proposals/{pid}/decide", {"action": "legitimate", "reason": "=HYPERLINK(1)"})
    r = ana.get("/api/metrics")[1]
    assert [c["tenant"] for c in r["tenants"]] == ["acme"]
    assert r["total"]["statuses"]["legitimate"] >= 1 and r["total"]["decided"] >= 1
    assert r["total"]["median_seconds"] is not None and r["total"]["p90_seconds"] >= 0
    assert {c["tenant"] for c in admin.get("/api/metrics")[1]["tenants"]} == {"acme", "globex"}
    assert ana.get("/api/metrics?tenant=globex")[0] == 404 and lucia.get("/api/report?tenant=acme")[0] == 404
    status_code, hdr, text = ana.raw("GET", "/api/report")
    assert (
        status_code == 200 and hdr["Content-Type"].startswith("text/csv") and "attachment" in hdr["Content-Disposition"]
    )
    rows = list(csv.DictReader(io.StringIO(text)))
    assert {f["tenant"] for f in rows} == {"acme"}
    row = next(f for f in rows if f["id"] == pid)
    assert row["status"] == "legitimate" and row["who"] == "ana" and row["reason"] == "'=HYPERLINK(1)"
    assert demo.nav().raw("GET", "/api/report")[0] == 401


def test_templates_and_query(demo: SetupSession) -> None:  # noqa: F811
    ana = demo.nav("ana")
    r = ana.get("/api/templates")[1]
    assert {p["id"] for p in r["templates"]} >= {"cloudflare", "akamai", "aws_alb", "cloudfront", "azure_fd", "f5_xc"}
    assert r["by_waf"]["azure_fd"] == "azure_fd"
    status_code, f = ana.get("/api/query?type=splunk&template=cloudflare&index=waf&domain=a.example")
    assert status_code == 200 and f["query"].startswith("search index=waf")
    assert ana.get("/api/query?type=splunk&index=a%22b&domain=a.example")[0] == 422


def test_origin_health(demo: SetupSession) -> None:  # noqa: F811
    services = demo.nav("admin").get("/api/tenants")[1]["tenants"][0]["services"]
    assert all(s["origin_warning"] == "" for s in services)


# --- forwarding of the audit log ------------------------------------------------


def _cfg(tmp_path: Path, **audit: Any) -> Any:
    web = {"waf": "cloudflare", "source": {"type": "file", "path": "x"}}
    return parse_config({"database": str(tmp_path / "a.db"), "services": {"web": web}, "audit": audit})


def test_webhook_forwarding_resumes_where_it_left_off(tmp_path: Path, server: Server) -> None:
    cfg = _cfg(tmp_path, webhook_env="SIEM_URL", signature_env="SIEM_SIGNATURE", allow_http=True)
    c = Centinela(cfg, {"SIEM_URL": f"{server.url}/events", "SIEM_SIGNATURE": "password"})
    c.db.audit_admin("ana", "add", "tenant:acme", "name=ACME")
    server.responds = lambda _: (500, {})
    with pytest.raises(CentinelaError):
        c.forward_audit()
    server.responds = lambda _: (200, {})
    server.requests.clear()
    c.forward_audit()
    (p,) = server.requests
    assert p["json"]["events"][0]["object"] == "tenant:acme" and p["headers"]["X-Centinela-Signature"].startswith(
        "sha256="
    )
    server.requests.clear()
    c.forward_audit()
    assert not server.requests
    c.db.close()


@pytest.mark.parametrize("schema", ["udp", "tcp"])
def test_forwarding_by_syslog(tmp_path: Path, schema: str) -> None:
    udp = schema == "udp"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(5)
        if not udp:
            s.listen()
        db = Store(tmp_path / "a.db")
        db.audit_admin("ana", "add", "tenant:acme", "with\nbreak")
        r = Forwarder({"syslog": f"{schema}://127.0.0.1:{s.getsockname()[1]}"}, {})
        assert r.send(db) == 1
        if udp:
            data = s.recv(10_000)
        else:
            connection, _ = s.accept()
            with connection:
                data = connection.recv(10_000)
            length, _, data = data.partition(b" ")
            assert int(length) == len(data)
        assert data.startswith(b"<110>1 ") and b"\n" not in data
        assert json.loads(data[data.index(b"{") :])["user"] == "ana"
        db.close()
