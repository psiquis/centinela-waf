"""The downloaded address lists: parsing, the daily schedule, matching and the console."""

import json

import pytest

from oaw import feeds
from oaw.store import Store

GOOGLE = json.dumps({"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}]})
TOR = "185.220.101.1\n185.220.101.2\n# a comment\n"
DROP = '{"cidr":"1.10.16.0/20","sblid":"SBL1"}\n{"type":"metadata"}\n'


def serve(url, _network):
    if "torproject" in url:
        return TOR
    if "drop_v" in url:
        return DROP
    if "ipsum" in url:
        return "45.148.10.141\n45.148.10.142\n"
    return GOOGLE


@pytest.fixture
def db(tmp_path):
    store = Store(str(tmp_path / "oaw.db"))
    yield store
    store.close()


def turn_on(db, *names, hour=4, own=()):
    feeds.save(db, {"enabled": list(names), "hour": hour, "own": list(own), "requested": {}})


def test_nothing_is_downloaded_until_a_list_is_on(db):
    assert feeds.refresh_due(db, None, fetch=pytest.fail) == []
    turn_on(db, "tor")
    assert feeds.refresh_due(db, None, fetch=serve) == ["tor"]
    assert feeds.data(db, "tor")["entries"] == 2


def test_once_a_day_at_the_chosen_hour(db):
    turn_on(db, "tor", hour=4)
    day = 1_800_000_000 - 1_800_000_000 % 86400
    feeds.refresh(db, "tor", None, serve)
    saved = {"tried": day + 5 * 3600, "updated": day + 5 * 3600, "failed": []}
    settings = feeds.config(db)
    assert not feeds.due(settings, "tor", saved, day + 23 * 3600)
    assert not feeds.due(settings, "tor", saved, day + 86400 + 3 * 3600)
    assert feeds.due(settings, "tor", saved, day + 86400 + 4 * 3600)


def test_download_now_respects_the_publisher_of_drop(db):
    now = 1_800_000_000
    settings = {"enabled": ["drop"], "hour": 4, "own": [], "requested": {"drop": now}}
    assert not feeds.due(settings, "drop", {"tried": now - 3600, "updated": now - 3600}, now)
    assert feeds.due(settings | {"requested": {"tor": now}}, "tor", {"tried": now - 3600, "updated": now - 3600}, now)


def test_a_failure_or_a_broken_answer_keeps_the_previous_copy(db):
    feeds.refresh(db, "tor", None, serve)
    good = feeds.data(db, "tor")

    def broken(_url, _network):
        return "0.0.0.0/0\n10.0.0.1\n<html>"

    feeds.refresh(db, "tor", None, broken)
    after = feeds.data(db, "tor")
    assert after["ranges"] == good["ranges"] and after["failed"] == ["Tor"] and after["updated"] == good["updated"]


def test_a_retry_waits_an_hour(db):
    saved = {"tried": 1_800_000_000, "updated": 0, "failed": ["Tor"]}
    settings = {"enabled": ["tor"], "hour": 4, "own": [], "requested": {}}
    assert not feeds.due(settings, "tor", saved, 1_800_000_000 + 60)
    assert feeds.due(settings, "tor", saved, 1_800_000_000 + 3600)


@pytest.mark.parametrize("address, cls", [
    ("66.249.64.5", "crawlers"), ("2001:4860:4801:10::9", "crawlers"), ("::ffff:66.249.64.5", "crawlers"),
    ("45.148.10.141", "reported"), ("1.10.17.1", "reported"), ("185.220.101.2", "tor"), ("8.8.8.8", "none"),
])  # fmt: skip
def test_classes(db, address, cls):
    turn_on(db, *feeds.FEEDS)
    assert len(feeds.refresh_due(db, None, fetch=serve)) == 4
    found = feeds.classify(db, {address: 10}, 10, {})
    assert found["class"] == cls
    assert address not in json.dumps(found)


def test_own_ranges_count_as_known_and_cannot_be_half_the_internet(db):
    turn_on(db, own=feeds.own_ranges(["203.0.113.7", " "]))
    assert feeds.classify(db, {"203.0.113.7": 3, "8.8.8.8": 1}, 4, {})["class"] == "crawlers"
    for bad in ("0.0.0.0/0", "10.0.0.0/8", "::/0", "nonsense"):
        with pytest.raises(ValueError):
            feeds.own_ranges([bad])


def test_nothing_to_compare_with(db):
    assert feeds.classify(db, {"8.8.8.8": 1}, 1, {}) is None
    turn_on(db, "tor")  # on, not downloaded yet
    assert feeds.classify(db, {"8.8.8.8": 1}, 1, {}) is None


def test_an_alert_of_the_cycle_is_classified_and_no_address_is_stored(tmp_path):  # type: ignore[no-untyped-def]
    from oaw import engine
    from tests.test_cycle_batch2 import T, history, line, set_up

    address = "66.249.64.5"
    rows = [*history(), {**line(T, n=2_000), "ip": address}, line(T + 600, n=2_000)]
    core = set_up(tmp_path, rows)
    turn_on(core.db, "crawlers")
    feeds.refresh(core.db, "crawlers", None, serve)
    service = core.cfg.services["web0"]
    core.backfill(service, 4, T)
    decision, pid = core.process(service, T)
    assert decision == engine.VOLUME_ALERT and pid
    found = core.db.proposal(pid)["data"]["feeds"]
    assert found["class"] == "crawlers" and found["lists"][0]["requests_pct"] == 100.0
    core.db.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert address.encode() not in (tmp_path / "c.db").read_bytes()


def test_the_lists_are_set_by_an_administrator(tmp_path, monkeypatch):  # type: ignore[no-untyped-def]
    from tests.test_server import set_up

    monkeypatch.setattr(feeds, "refresh_due", lambda *a, **k: [])  # the watcher of the server does not go out
    server = set_up(tmp_path)
    try:
        admin, ana = server.nav("admin"), server.nav("ana")
        assert ana.get("/api/feeds")[0] == 403 and ana.post("/api/feeds", {"enabled": []})[0] == 403
        assert not any(x["enabled"] for x in admin.get("/api/feeds")[1]["feeds"])
        assert admin.post("/api/feeds", {"enabled": ["nope"]})[0] == 422
        assert admin.post("/api/feeds", {"enabled": [], "hour": 24})[0] == 422
        refused = admin.post("/api/feeds", {"enabled": [], "own": ["0.0.0.0/0"]})
        assert refused[0] == 422 and "0.0.0.0/0" in refused[1]["error"]
        assert admin.post("/api/feeds", {"enabled": ["tor"], "hour": 3, "own": ["203.0.113.7"]})[0] == 200
        assert admin.post("/api/feeds/update")[0] == 200
        shown = admin.get("/api/feeds")[1]
        assert (shown["hour"], shown["own"]) == (3, ["203.0.113.7/32"])
        assert [x["id"] for x in shown["feeds"] if x["enabled"] and x["waiting"]] == ["tor"]
    finally:
        server.soc.halt()
