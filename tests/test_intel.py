"""Threat intelligence with the API key of each client: what leaves, what is kept and who may set it up."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from oaw import intel
from oaw.errors import ExternalServiceError
from oaw.inventory import Inventory
from oaw.secrets_cleanup import _needed, purge_tenant
from oaw.store import Store

ENV = {"OAW_SECRET_ACME__INTEL_ABUSEIPDB": "the-key"}


@pytest.fixture
def db(tmp_path: Path) -> Store:
    a = Store(tmp_path / "s.db")
    for tenant in ("acme", "globex"):
        Inventory(a).add_tenant(tenant, tenant.title())
    return a


def turn_on(db: Store, tenant: str = "acme", enabled: bool = True) -> None:
    secret = intel.secret_name(tenant, "abuseipdb")
    intel.save(db, tenant, {"abuseipdb": {"enabled": enabled, "secret_env": secret}})


class Fake:
    """Stands for AbuseIPDB: the score of each address, and what was asked of it."""

    def __init__(self, scores: dict[str, int], error: Exception | None = None):
        self.scores, self.error, self.asked = scores, error, []

    def json(self, method: str, path: str) -> Any:
        address = path.split("ipAddress=")[1].split("&")[0]
        self.asked.append(address)
        if self.error:
            raise self.error
        score = self.scores.get(address, 0)
        return {"data": {"abuseConfidenceScore": score, "totalReports": 3 if score else 0}}


def use(monkeypatch: pytest.MonkeyPatch, fake: Fake) -> None:
    monkeypatch.setattr(intel, "client_for", lambda *a: fake)


def ask(db: Store, counts: dict[str, int], cache: intel.Cache | None = None, tenant: str = "acme") -> list[Any]:
    return intel.lookup(db, tenant, ENV, None, counts, sum(counts.values()), {} if cache is None else cache)


def test_only_totals_come_back_and_only_public_addresses_leave(db, monkeypatch):  # type: ignore[no-untyped-def]
    turn_on(db)
    fake = Fake({"8.8.4.4": 100, "1.1.1.1": 10})
    use(monkeypatch, fake)
    counts = {"8.8.4.4": 60, "1.1.1.1": 20, "9.9.9.9": 10, "10.0.0.7": 5, "192.168.1.1": 3, "not an ip": 2}
    [found] = ask(db, counts)
    assert fake.asked == ["8.8.4.4", "1.1.1.1", "9.9.9.9"]
    assert (found["addresses"], found["checked"], found["reported"], found["high"]) == (3, 3, 2, 1)
    assert found["high_requests_pct"] == 60.0 and found["error"] == ""
    assert not any(address in json.dumps(found) for address in counts)


def test_the_busiest_are_asked_and_the_answers_are_remembered_for_that_client(db, monkeypatch):  # type: ignore[no-untyped-def]
    turn_on(db)
    turn_on(db, "globex")
    fake = Fake({})
    use(monkeypatch, fake)
    counts = {f"8.8.{i}.1": 100 - i for i in range(intel.ADDRESSES + 5)}
    cache: intel.Cache = {}
    [found] = ask(db, counts, cache)
    assert found["checked"] == intel.ADDRESSES == len(fake.asked) and found["addresses"] == len(counts)
    ask(db, counts, cache)
    assert len(fake.asked) == intel.ADDRESSES
    env = {intel.secret_name("globex", "abuseipdb"): "other"}
    intel.lookup(db, "globex", env, None, counts, sum(counts.values()), cache)
    assert len(fake.asked) == 2 * intel.ADDRESSES  # another client, another key: nothing is shared


@pytest.mark.parametrize(("status", "code"), [(401, "key"), (429, "quota"), (500, "unavailable")])
def test_a_failure_stops_asking_and_is_told(db, monkeypatch, status, code):  # type: ignore[no-untyped-def]
    turn_on(db)
    fake = Fake({}, ExternalServiceError("no", status))
    use(monkeypatch, fake)
    [found] = ask(db, {"8.8.8.8": 1, "1.1.1.1": 1})
    assert found["error"] == code and found["checked"] == 0 and len(fake.asked) == 1


def test_off_without_a_key_or_without_addresses_nothing_is_asked(db, monkeypatch):  # type: ignore[no-untyped-def]
    fake = Fake({})
    use(monkeypatch, fake)
    assert ask(db, {"8.8.8.8": 1}) == []  # not set up
    turn_on(db, enabled=False)
    assert ask(db, {"8.8.8.8": 1}) == []
    turn_on(db)
    assert ask(db, {"10.0.0.1": 1}) == []
    assert intel.lookup(db, "acme", {}, None, {"8.8.8.8": 1}, 1, {}) == []
    assert fake.asked == []


def test_the_key_is_kept_while_the_client_is_active_and_goes_with_it(db, tmp_path):  # type: ignore[no-untyped-def]
    turn_on(db)
    secret = intel.secret_name("acme", "abuseipdb")
    assert secret in _needed(db)
    secrets = tmp_path / "secrets.env"
    secrets.write_text(f"{secret}=the-key\nOTHER=1\n")
    from oaw.config import Config

    cfg = Config(database=str(tmp_path / "s.db"), expiry_hours=24, silence_hours=6, services={})
    purge_tenant(db, cfg, secrets, "acme", "test")
    assert secrets.read_text() == "OTHER=1\n" and intel.configured(db, "acme") == {}


def test_an_alert_of_the_cycle_gets_the_totals_and_no_address_is_stored(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    from oaw import engine
    from tests.test_cycle_batch2 import T, history, line, set_up

    address = "185.199.108.153"
    rows = [*history(), {**line(T, n=2_000), "ip": address}, line(T + 600, n=2_000)]
    core = set_up(tmp_path, rows)
    core.env = {intel.secret_name("local", "abuseipdb"): "the-key"}
    turn_on(core.db, "local")
    fake = Fake({address: 90})
    use(monkeypatch, fake)
    service = core.cfg.services["web0"]
    core.backfill(service, 4, T)
    decision, pid = core.process(service, T)
    assert decision == engine.VOLUME_ALERT and pid and fake.asked == [address]
    [found] = core.db.proposal(pid)["data"]["intel"]
    assert (found["high"], found["high_requests_pct"]) == (1, 100.0)
    core.db.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert address.encode() not in (tmp_path / "c.db").read_bytes()


def test_keys_are_set_up_by_an_administrator_and_never_given_back(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    from tests.test_server import set_up

    server = set_up(tmp_path)
    try:
        admin, ana = server.nav("admin"), server.nav("ana")
        base = "/api/tenants/acme/intel"
        assert ana.get(base)[0] == 403 and ana.post(f"{base}/abuseipdb", {"key": "k"})[0] == 403
        assert admin.post(f"{base}/abuseipdb", {"enabled": True})[0] == 422  # no key yet
        assert admin.post(f"{base}/other", {"key": "k"})[0] == 404
        assert admin.post(f"{base}/abuseipdb", {"key": "s3cret-key"})[0] == 200
        listed = admin.get(base)[1]
        assert [x["id"] for x in listed["providers"]] == ["abuseipdb", "virustotal", "greynoise"]
        assert listed["providers"][0] == {"id": "abuseipdb", "name": "AbuseIPDB", "enabled": True, "has_key": True}
        assert "s3cret-key" not in json.dumps(listed)
        assert "s3cret-key" in (tmp_path / "secrets.env").read_text()
        use(monkeypatch, Fake({}))
        assert admin.post(f"{base}/abuseipdb/test")[1]["ok"]
        use(monkeypatch, Fake({}, ExternalServiceError("no", 401, public="rejected")))
        failed = admin.post(f"{base}/abuseipdb/test")[1]
        assert not failed["ok"] and failed["error"] == "rejected"
        assert admin.post(f"{base}/abuseipdb", {"enabled": False})[0] == 200
        assert admin.get(base)[1]["providers"][0] == {**listed["providers"][0], "enabled": False}
        assert admin.post(f"{base}/abuseipdb/remove")[0] == 200
        assert "s3cret-key" not in (tmp_path / "secrets.env").read_text()
        assert admin.post(f"{base}/abuseipdb/remove")[0] == 404
    finally:
        server.soc.halt()


class Answers:
    """Stands for one service: a fixed answer or error for each address."""

    def __init__(self, by_address: dict[str, Any]):
        self.by_address, self.asked = by_address, []

    def json(self, method: str, path: str) -> Any:
        address = path.rsplit("/", 1)[1]
        self.asked.append(address)
        answer = self.by_address[address]
        if isinstance(answer, Exception):
            raise answer
        return answer


def only(db: Store, monkeypatch: pytest.MonkeyPatch, provider: str, fake: Answers, counts: dict[str, int]) -> Any:
    secret = intel.secret_name("acme", provider)
    intel.save(db, "acme", {provider: {"enabled": True, "secret_env": secret}})
    use(monkeypatch, fake)  # type: ignore[arg-type]
    [found] = intel.lookup(db, "acme", {secret: "k"}, None, counts, sum(counts.values()), {})
    return found


def test_virustotal_counts_the_engines_that_call_an_address_malicious(db, monkeypatch):  # type: ignore[no-untyped-def]
    def engines(n: int) -> Any:
        return {"data": {"attributes": {"last_analysis_stats": {"malicious": n}}}}

    counts = {"8.8.4.4": 50, "1.1.1.1": 30, "9.9.9.9": 20}
    fake = Answers({"8.8.4.4": engines(12), "1.1.1.1": engines(1), "9.9.9.9": engines(0)})
    found = only(db, monkeypatch, "virustotal", fake, counts)
    assert (found["checked"], found["reported"], found["high"], found["high_requests_pct"]) == (3, 2, 1, 50.0)


def test_greynoise_not_found_is_an_answer_and_only_ipv4_is_asked(db, monkeypatch):  # type: ignore[no-untyped-def]
    missing = ExternalServiceError("not found")
    missing.status_code = 404
    fake = Answers({
        "8.8.4.4": {"noise": True, "riot": False, "classification": "malicious"},
        "1.1.1.1": {"noise": False, "riot": True, "classification": "benign"},
        "9.9.9.9": missing,
    })  # fmt: skip
    counts = {"8.8.4.4": 50, "1.1.1.1": 30, "9.9.9.9": 10, "2a00:1450:4001::1": 10}
    found = only(db, monkeypatch, "greynoise", fake, counts)
    assert "2a00:1450:4001::1" not in fake.asked and found["addresses"] == 3 and found["error"] == ""
    assert (found["checked"], found["noise"], found["benign"], found["reported"]) == (3, 1, 1, 1)


@pytest.mark.parametrize("provider", ["virustotal", "greynoise"])
def test_an_answer_without_data_is_not_counted_as_clean(db, monkeypatch, provider):  # type: ignore[no-untyped-def]
    found = only(db, monkeypatch, provider, Answers({"8.8.4.4": {}}), {"8.8.4.4": 5})
    assert found["checked"] == 0 and found["error"] == "unavailable"


def test_virustotal_goes_on_after_an_address_it_does_not_know(db, monkeypatch):  # type: ignore[no-untyped-def]
    missing = ExternalServiceError("not found")
    missing.status_code = 404
    fake = Answers({"8.8.4.4": missing, "1.1.1.1": {"data": {"attributes": {"last_analysis_stats": {"malicious": 9}}}}})
    found = only(db, monkeypatch, "virustotal", fake, {"8.8.4.4": 60, "1.1.1.1": 40})
    assert (found["checked"], found["unknown"], found["high"], found["error"]) == (1, 1, 1, "")
