"""Findings 12 to 18 of the review of 0.6.0: approvals, safeguards, audit, secrets and smaller holes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from centinela.auth import Auth
from centinela.config import load, parse_config, read_secrets
from centinela.errors import CentinelaError, ConfigError, ExternalServiceError
from centinela.http import Network, addresses
from centinela.inventory import Inventory, write_secret
from centinela.notifications import Remote
from centinela.secrets_cleanup import prune_secrets, purge_tenant
from centinela.store import APPROVED, EXPIRED, PENDING, Store
from centinela.wizard import migrate_config
from tests.test_review_cycle import ZONE_RE, Waf, actions, configure, proposes, set_up  # noqa: F401
from tests.test_server import PASSWORD, SPLUNK, SetupSession
from tests.test_server import set_up as soc_server

# --- 12. an approval is for what was seen -------------------------------------------


@pytest.mark.parametrize("change", [{"waf_options": {"action": "managed_challenge"}}, {"zone": "b" * 32}])
def test_12_a_change_after_approval_asks_again(set_up: Any, change: dict[str, Any]) -> None:  # noqa: F811
    c, _, _ = set_up()
    pid = proposes(c)
    c.approve(pid, "ana", "public")
    c, waf, _ = set_up(**change, allow_visitor_impact=True)
    with pytest.raises(CentinelaError, match="approve it again"):
        c.approve(pid, "luis", "go", apply=True)
    assert waf.deployed_rules == {} and c.db.proposal(pid)["status"] == PENDING
    assert actions(c, pid)[-1] == ("luis", "approval_invalidated")
    c.approve(pid, "ana", "seen the new one")
    approved = json.loads(c.db.audit(pid)[-1]["detail"])["approved"]
    assert approved["zone"] == change.get("zone", ZONE_RE) and approved["expression"]


def test_12_nobody_decides_for_a_week(set_up: Any) -> None:  # noqa: F811
    c, _, _ = set_up()
    pid = proposes(c)
    c.db.db.execute("UPDATE proposals SET created=created-700000, last_seen=0")
    with pytest.raises(CentinelaError):
        c.approve(pid, "ana", "late")
    assert c.db.proposal(pid)["status"] == EXPIRED


# --- 13 to 16. through the server ---------------------------------------------------


@pytest.fixture
def soc(tmp_path: Path) -> Iterator[SetupSession]:
    m = soc_server(tmp_path)
    yield m
    m.soc.halt()


def onboard(soc: SetupSession) -> Any:
    admin = soc.nav("admin")
    assert admin.post("/api/tenants/acme/connections", SPLUNK)[0] == 200
    return admin


SERVICE = {"id": "web", "waf": "akamai", "connection": "siem", "source": {"query": "search index=waf"}}


@pytest.mark.parametrize("relaxed", [{"allow_block": True}, {"allow_visitor_impact": True}, {"dual_approval": False}])
def test_13_the_console_cannot_relax_a_safeguard(soc: SetupSession, relaxed: dict[str, Any]) -> None:
    admin = onboard(soc)
    status_code, r = admin.post("/api/tenants/acme/services", SERVICE | relaxed)
    assert (status_code, r["code"]) == (422, "permission_server_only")
    assert admin.post("/api/tenants/acme/services", SERVICE)[0] == 200
    status_code, r = admin.post("/api/tenants/acme/services/web", relaxed)
    assert (status_code, r["code"]) == (422, "permission_server_only")


def test_13_the_server_file_can(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    cfg = parse_config(
        {"mode": "soc", "permissions": {"acme/*": {"dual_approval": False}, "acme/web": {"allow_block": True}}}
    )
    inv = Inventory(db, "x", cfg.permissions)
    inv.add_tenant("acme", "ACME")
    inv.add_connection("acme", "siem", "splunk", {"url": "https://s.example"})
    s = inv.add_service("acme", "web", {k: v for k, v in SERVICE.items() if k != "id"})
    assert s.allow_block and s.dual_approval is False
    with pytest.raises(ConfigError):
        parse_config({"mode": "soc", "permissions": {"acme": {"allow_block": True}}})


def test_13_an_administrator_needs_the_password_again_and_others_hear_of_it(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    new = {"name": "eve", "password": "a long and odd passphrase", "role": "admin"}
    assert admin.post("/api/users", new)[1]["code"] == "current_password_required"
    assert admin.post("/api/users", new | {"current_password": "not it at all"})[1]["code"] == "current_password_wrong"
    assert admin.post("/api/users/ana", {"role": "admin"})[0] == 422
    assert admin.post("/api/users", new | {"current_password": PASSWORD})[0] == 200
    db = soc.db()
    assert [n["message"]["code"] for n in db.unsent_notices()] == ["notice_user_added"]
    db.close()


def zones_of(server: Any, by_token: dict[str, list[str]]) -> None:
    """Each Cloudflare token sees its own domains."""

    def responds(seen: Any) -> tuple[int, dict[str, Any]]:
        token = server.requests[-1]["headers"]["Authorization"].removeprefix("Bearer ")
        return 200, {"result": [{"id": z, "name": f"{z[:1]}.example"} for z in by_token.get(token, [])]}

    server.responds = responds


def test_13_apply_and_zone_are_checked_on_save(soc: SetupSession, server: Any) -> None:
    mine, theirs, unseen = "a" * 32, "b" * 32, "c" * 32
    zones_of(server, {"token-acme-123": [mine], "token-beta-123": [theirs, mine]})
    admin = soc.nav("admin")
    assert admin.post("/api/tenants", {"id": "beta", "name": "Beta"})[0] == 200
    for tenant in ("acme", "beta"):
        cf = {"id": "cf", "type": "cloudflare", "data": {"url": server.url}, "secret": f"token-{tenant}-123"}
        assert admin.post(f"/api/tenants/{tenant}/connections", cf)[0] == 200
    assert admin.post("/api/tenants/acme/connections", SPLUNK)[0] == 200
    base, web = "/api/tenants/acme/services", {"id": "web", "connection": "cf", "waf": "cloudflare", "zone": mine}
    proof = {"current_password": PASSWORD}

    assert admin.post(base, web | {"allow_apply": True})[1]["code"] == "current_password_required"
    splunk = web | {"connection": "siem", "source": {"query": "search index=waf"}, "allow_apply": True} | proof
    assert admin.post(base, splunk)[1]["code"] == "apply_needs_own_connection"
    assert admin.post(base, web | {"zone": unseen})[1]["code"] == "zone_not_visible"
    assert admin.post(base, web)[0] == 200
    assert admin.post(f"{base}/web", {"allow_apply": True})[1]["code"] == "current_password_required"
    assert admin.post(f"{base}/web", {"zone": theirs} | proof)[1]["code"] == "zone_not_visible"
    assert admin.post(f"{base}/web", {"allow_apply": True} | proof)[0] == 200
    assert admin.post(f"{base}/web", {"window_minutes": 15})[0] == 200  # nothing sensitive: not asked

    # the token of the other client also sees it, but it is already someone's
    other = admin.post("/api/tenants/beta/services", web)
    assert other[1]["code"] == "zone_of_another_client"
    db = soc.db()
    told = [n["message"] for n in db.unsent_notices() if n["message"]["code"] == "notice_service_settings"]
    assert [m["params"]["service"] for m in told] == ["acme/web"] and "allow_apply" in told[0]["params"]["what"]
    db.close()


def test_13_a_new_target_needs_the_password(soc: SetupSession) -> None:
    admin = onboard(soc)
    assert admin.post("/api/tenants/acme/services", SERVICE)[0] == 200
    target = {"target": {"contract": "1-ABC", "security_config": "main", "security_policy": "ab_1"}}
    assert admin.post("/api/tenants/acme/services/web", target)[1]["code"] == "current_password_required"
    answer = admin.post("/api/tenants/acme/services/web", target | {"current_password": PASSWORD})
    assert answer[0] == 200, answer
    # removing and bringing back the same service changes nothing that matters
    for active in (False, True):
        assert admin.post("/api/tenants/acme/services/web", {"active": active})[0] == 200


def test_15_and_16_failures_slow_down_and_are_audited(soc: SetupSession) -> None:
    n = soc.nav()
    for _ in range(7):
        n.post("/api/login", {"user": "admin", "password": "wrong wrong wrong"})
    ana = soc.nav("ana")
    assert ana.get("/api/users")[0] == 403
    db = soc.db()
    assert Auth(db).log_in("admin", PASSWORD)  # nothing locks the account
    done = [x["action"] for x in db.admin_audit()]
    assert done.count("login_failed") == 5 and "login_delayed" in done and "refused" in done
    assert db.verify_audit() == []
    db.db.execute("UPDATE admin_audit SET user='someone' WHERE action='login_failed'")
    assert db.verify_audit()
    db.close()


def test_16_a_long_value_does_not_push_out_the_others(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    db.audit_admin("a", "change", "x", {"old": "o" * 5000, "new": "n", "odd": "1, role=admin"})
    (row,) = db.admin_audit()
    assert json.loads(row["data"])["new"] == "n" and 'odd="1, role=admin"' in row["detail"]
    for i in range(3):
        db.audit_admin("a", "change", "x", f"n={i}")
    db.db.execute("DELETE FROM admin_audit WHERE detail='n=1'")
    assert db.verify_audit()
    db.close()


def test_16_downloads_are_limited(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    answers = [admin.raw("GET", "/api/report")[0] for _ in range(21)]
    assert answers[-1] == 429 and answers[0] == 200


def test_18_date_filter_out_of_range_and_one_deployment_at_a_time(soc: SetupSession) -> None:
    admin = onboard(soc)
    assert admin.get("/api/report?since=999999999999")[0] == 400
    assert admin.post("/api/tenants/acme/services", SERVICE)[0] == 200
    path = "/api/tenants/acme/services/web/deployments"
    assert admin.post(path, {"hours": 1, "reason": "release"})[0] == 200
    assert admin.post(path, {"hours": 168, "reason": "again"})[1]["code"] == "deployment_already_open"


# --- 17. secrets --------------------------------------------------------------------


def test_17_secrets_go_when_nothing_needs_them(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    cfg = parse_config({"mode": "soc", "cloudflare": {"secret_env": "CENT_ACME_GLOBAL"}})
    inv, path = Inventory(db), tmp_path / "secrets.env"
    inv.add_tenant("acme", "ACME")
    name = inv.add_connection("acme", "siem", "splunk", {"url": "https://s.example"})
    for n in (name, "CENT_ACME_GLOBAL", "BY_HAND"):
        write_secret(path, n, "value-value")
    assert prune_secrets(db, cfg, path) == []
    inv.deactivate_connection("acme", "siem")
    assert prune_secrets(db, cfg, path) == [name]
    assert "BY_HAND" in path.read_text() and "CENT_ACME_GLOBAL" in path.read_text()


def test_17_purge_leaves_nothing_of_the_tenant(tmp_path: Path) -> None:
    db = Store(tmp_path / "s.db")
    cfg = parse_config({"mode": "soc"})
    inv, path = Inventory(db), tmp_path / "secrets.env"
    for t in ("acme", "globex"):
        inv.add_tenant(t, f"{t} secretive name")
        write_secret(path, inv.add_connection(t, "siem", "splunk", {"url": f"https://{t}.example"}), f"secret-of-{t}")
        db.create_proposal(f"{t}/web", 600, "alert_without_rule", "x", None, {"shifts": []}, tenant=t)
    Auth(db).add_user("ana", "a long and odd passphrase", "analyst", ["acme", "globex"])
    purge_tenant(db, cfg, path, "acme", "console")
    assert [t["id"] for t in inv.tenants()] == ["globex"] and Auth(db).user("ana").tenants == ("globex",)
    assert "secret-of-acme" not in path.read_text() and "secret-of-globex" in path.read_text()
    assert [x for x in db.admin_audit() if "acme" in x["object"] + x["detail"]][-1]["action"] == "purge"
    assert db.verify_audit() == []
    db.close()
    assert b"acme secretive name" not in (tmp_path / "s.db").read_bytes()


# --- 18. smaller ones ---------------------------------------------------------------


def test_18_notes_do_not_turn_into_links_in_teams() -> None:
    p = {"id": "0a1b2c3d", "service": "s", "status": PENDING, "decision": "alert_without_rule", "expires": None,
         "data": {"shifts": [], "signals": {}, "measurements": {}, "reason": "x",
                  "actors": [{"note": "[click](https://evil.example)", "requests": 1}]}}  # fmt: skip
    channel = Remote({"type": "teams", "url_env": "U"}, {"U": "https://hooks.example/x"})
    body = json.dumps(channel._body(p, None))
    assert "[click](https" not in body


def test_18_translated_addresses_are_judged_by_where_they_go() -> None:
    for host in ("64:ff9b::a00:1", "2002:a00:1::"):
        with pytest.raises(ExternalServiceError):
            addresses(host, 443, Network(()))


def test_18_an_existing_database_is_closed(tmp_path: Path) -> None:
    Store(tmp_path / "s.db").close()
    os.chmod(tmp_path / "s.db", 0o644)
    Store(tmp_path / "s.db").close()
    assert (tmp_path / "s.db").stat().st_mode & 0o077 == 0


def test_18_two_processes_create_one_rule(tmp_path: Path) -> None:
    code = (
        "import sys, time\nfrom centinela.locks import across_processes\n"
        "with across_processes(sys.argv[1], 7):\n print('in', flush=True)\n time.sleep(1.5)\n"
    )
    lock = str(tmp_path / "x.lock")
    from centinela.locks import across_processes

    with subprocess.Popen([sys.executable, "-c", code, lock], stdout=subprocess.PIPE, text=True) as other:
        assert other.stdout and other.stdout.readline() == "in\n"
        started = time.monotonic()
        with across_processes(lock, 7):
            assert time.monotonic() - started > 1


def test_18_migrate_config_finishes_what_was_left_halfway(tmp_path: Path) -> None:
    path = tmp_path / "centinela.toml"
    path.write_text('[services.web]\nwaf = "aws"\n[services.web.source]\ntype = "splunk"\nurl = "https://s.example"\n'
                    'secret_env = "SIEM_SECRET"\nquery = "search x"\n')  # fmt: skip
    old = tmp_path / "secretos.env"
    old.write_text("SIEM_SECRETO=abc\n")
    old.chmod(0o600)
    migrate_config(path)
    assert read_secrets(path)["SIEM_SECRET"] == "abc"


def test_18_secrets_of_any_name_are_hidden(tmp_path: Path) -> None:
    (tmp_path / "centinela.toml").write_text(
        f'mode = "soc"\ndatabase = "{tmp_path}/soc.db"\n[cloudflare]\nsecret_env = "MY_TOKEN"\n'
    )
    from centinela.watcher import LiveConfig

    assert "MY_TOKEN" in LiveConfig(tmp_path / "centinela.toml", load(tmp_path / "centinela.toml")).secret_names()
    assert APPROVED
