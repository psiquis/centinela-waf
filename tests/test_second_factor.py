"""The second factor is optional: each user turns it on for themselves, and nothing forces it."""

import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest

from oaw import auth as module
from oaw import totp
from oaw.api import LoginAttempts, Rejection
from oaw.auth import Auth, SecondFactorDelayed, SecondFactorNeeded, SecondFactorWrong
from oaw.cli import main
from oaw.errors import OAWError
from oaw.store import SCHEMA, Store
from tests.test_server import PASSWORD, SetupSession, soc  # noqa: F401  (the fixture)

T = 1_800_000_000
BODY = {"user": "ana", "password": PASSWORD}


@pytest.fixture(autouse=True)
def _the_clock_stands_still(clock: Any) -> None:
    """A code lasts thirty seconds and the first wait after wrong codes two. A test that asks the server several
    things may take longer than either on a busy machine, so here the program has the stopped clock of
    ``conftest``: ``module.time`` is that clock, and the codes of the tests are worked out from it."""


def _now_code(secret: str, shift: int = 0) -> str:
    return totp.code(secret, totp.counter_at(module.time.time()) + shift)


def test_without_a_second_factor_the_login_is_the_same_as_always(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    assert ana.get("/api/session")[1]["totp"] is False
    # a code nobody asked for does not get in the way
    assert soc.nav().post("/api/login", {"user": "ana", "password": PASSWORD, "code": "123456"})[0] == 200


def test_turning_it_on_asks_for_the_password_and_a_code(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    status, r = ana.post("/api/my-totp/begin", {"password": "not this one at all"})
    # 422 and not 401: the session is still good, and the console takes a 401 for "session ended"
    assert status == 422 and r["code"] == "current_password_wrong" and ana.get("/api/session")[0] == 200
    assert ana.post("/api/my-totp/confirm", {"code": "123456"})[0] == 422  # nothing started
    status, started = ana.post("/api/my-totp/begin", {"password": PASSWORD})
    assert status == 200 and started["uri"].startswith("otpauth://totp/") and started["secret"] in started["uri"]
    assert ana.get("/api/session")[1]["totp"] is False  # not on until a code proves the app has the secret
    status, r = ana.post("/api/my-totp/confirm", {"code": "000000"})
    assert status == 422 and r["code"] == "totp_code_wrong"
    status, r = ana.post("/api/my-totp/confirm", {"code": _now_code(started["secret"])})
    assert status == 200 and len(r["recovery_codes"]) == 10
    assert ana.get("/api/session")[1]["totp"] is True
    assert ana.post("/api/my-totp/begin", {"password": PASSWORD})[0] == 422  # already on


def test_with_it_on_the_login_needs_the_code_once(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    secret = ana.post("/api/my-totp/begin", {"password": PASSWORD})[1]["secret"]
    step = totp.counter_at(module.time.time())
    recovery = ana.post("/api/my-totp/confirm", {"code": totp.code(secret, step)})[1]["recovery_codes"]
    body = {"user": "ana", "password": PASSWORD}
    status, r = soc.nav().post("/api/login", body)
    assert status == 401 and r["code"] == "totp_required"
    # a wrong password says nothing about the second factor
    status, r = soc.nav().post("/api/login", {"user": "ana", "password": "not this one at all", "code": "000000"})
    assert status == 401 and r["code"] == "bad_credentials"
    status, r = soc.nav().post("/api/login", body | {"code": "000000"})  # right password, so it may be said
    assert status == 401 and r["code"] == "totp_code_wrong"
    # the code that confirmed the set-up was already used: the next step is needed
    assert soc.nav().post("/api/login", body | {"code": totp.code(secret, step)})[0] == 401
    fresh = totp.code(secret, step + 1)
    assert soc.nav().post("/api/login", body | {"code": fresh})[0] == 200
    assert soc.nav().post("/api/login", body | {"code": fresh})[0] == 401  # not twice
    # a recovery code gets in once
    assert soc.nav().post("/api/login", body | {"code": recovery[0].upper()})[0] == 200
    assert soc.nav().post("/api/login", body | {"code": recovery[0]})[0] == 401


def test_turning_it_off(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    secret = ana.post("/api/my-totp/begin", {"password": PASSWORD})[1]["secret"]
    ana.post("/api/my-totp/confirm", {"code": _now_code(secret)})
    status, r = ana.post("/api/my-totp/disable", {"password": "not this one at all", "code": _now_code(secret, 1)})
    assert status == 422 and r["code"] == "current_password_wrong" and ana.get("/api/session")[0] == 200
    # the password and an open session are not enough to take the factor away: a code is asked for too
    status, r = ana.post("/api/my-totp/disable", {"password": PASSWORD})
    assert status == 422 and r["code"] == "totp_required"
    status, r = ana.post("/api/my-totp/disable", {"password": PASSWORD, "code": "000000"})
    assert status == 422 and r["code"] == "totp_code_wrong" and ana.get("/api/session")[1]["totp"] is True
    assert ana.post("/api/my-totp/disable", {"password": PASSWORD, "code": _now_code(secret, 1)})[0] == 200
    assert soc.nav().post("/api/login", {"user": "ana", "password": PASSWORD})[0] == 200
    db = soc.db()
    try:
        assert db.db.execute("SELECT count(*) FROM recovery_codes").fetchone()[0] == 0
        # an administrator at the command line can do the same for someone who lost the device
        secret = Auth(db).totp_begin("ana")["secret"]
        Auth(db).totp_confirm("ana", _now_code(secret))
        assert Auth(db).has_totp("ana")
        Auth(db, "console").totp_disable("ana", detail="command line")
        assert not Auth(db).has_totp("ana")
        last = db.db.execute("SELECT user, action, detail FROM admin_audit ORDER BY id DESC LIMIT 1").fetchone()
        assert tuple(last) == ("console", "second_factor_off", "command line")
    finally:
        db.close()


# --- straight against Auth, with the clock in hand ----------------------------------


@pytest.fixture
def auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Auth:
    monkeypatch.setattr(module, "_N", 2**10)  # many logins here, and the cost of the password is not the point
    x = Auth(Store(tmp_path / "s.db"))
    x.add_user("ana", PASSWORD, "analyst")
    return x


def _enrol(auth: Auth, t: int = T, token: str = "") -> tuple[str, list[str]]:
    secret = auth.totp_begin("ana", t)["secret"]
    return secret, auth.totp_confirm("ana", totp.code(secret, totp.counter_at(t)), token, t)


def _at(secret: str, t: int) -> str:
    return totp.code(secret, totp.counter_at(t))


def _wrong(secret: str, t: int) -> str:
    valid = {totp.code(secret, totp.counter_at(t) + d) for d in (-1, 0, 1)}
    return next(c for c in ("000000", "111111", "222222", "333333") if c not in valid)


def _notices(auth: Auth) -> list[str]:
    return [n["message"]["code"] for n in auth.db.unsent_notices()]


def _audited(auth: Auth) -> list[str]:
    return [f["action"] for f in auth.db.db.execute("SELECT action FROM admin_audit ORDER BY id")]


def test_wrong_codes_are_limited_per_account_whatever_the_address(auth: Auth) -> None:
    secret, recovery = _enrol(auth)
    t = T + 60
    with pytest.raises(SecondFactorNeeded):
        auth.log_in("ana", PASSWORD, t)
    for i in range(module.CODE_FREE):
        assert "notice_second_factor_guessing" not in _notices(auth)
        with pytest.raises(SecondFactorWrong):  # Auth knows nothing of addresses: these may come from anywhere
            auth.log_in("ana", PASSWORD, t + i, code=_wrong(secret, t + i))
    assert _notices(auth).count("notice_second_factor_guessing") == 1  # the password is probably known
    t += module.CODE_FREE
    with pytest.raises(SecondFactorDelayed) as delayed:  # now not even the right code is looked at
        auth.log_in("ana", PASSWORD, t, code=_at(secret, t))
    assert delayed.value.until > t and auth.code_delays(t) == {"ana": delayed.value.until}
    # each further wrong one waits twice as long, never more than the maximum
    waits, t = [], delayed.value.until
    for _ in range(12):
        with pytest.raises(SecondFactorWrong):
            auth.log_in("ana", PASSWORD, t, code=_wrong(secret, t))
        with pytest.raises(SecondFactorDelayed) as delayed:
            auth.log_in("ana", PASSWORD, t, code=_wrong(secret, t))
        waits.append(delayed.value.until - t)
        t = delayed.value.until
    assert waits[:3] == [4, 8, 16] and waits[-1] == module.CODE_WAIT_MAX == max(waits)
    # the way out for the real user while someone guesses: a recovery code is neither delayed nor counted
    with pytest.raises(SecondFactorWrong):
        auth.log_in("ana", PASSWORD, t, code=_wrong(secret, t))
    assert auth.log_in("ana", PASSWORD, t, code=recovery[0])
    # once the wait is over a right code gets in and the count starts again
    t += module.CODE_WAIT_MAX
    assert auth.log_in("ana", PASSWORD, t, code=_at(secret, t)) and auth.code_delays(t) == {}
    row = auth.db.db.execute("SELECT failures, locked_until FROM users WHERE name='ana'").fetchone()
    assert tuple(row) == (0, 0)


def test_only_attempts_with_the_right_password_count(auth: Auth) -> None:
    """Otherwise anyone who knows a user name could delay that user."""
    secret, _ = _enrol(auth)
    t = T + 60
    for i in range(module.CODE_FREE + 3):
        assert auth.log_in("ana", "not the password at all", t + i, code=_wrong(secret, t)) is None
    assert auth.db.db.execute("SELECT failures FROM users WHERE name='ana'").fetchone()[0] == 0
    assert auth.log_in("ana", PASSWORD, t + 30, code=_at(secret, t + 30))


def test_the_count_is_forgotten_after_a_day_and_an_admin_can_clear_it(auth: Auth) -> None:
    secret, _ = _enrol(auth)
    for _ in range(2):
        t = T + 60
        for i in range(module.CODE_FREE):
            with pytest.raises(SecondFactorWrong):
                auth.log_in("ana", PASSWORD, t + i, code=_wrong(secret, t + i))
        with pytest.raises(SecondFactorDelayed):
            auth.log_in("ana", PASSWORD, t + 5, code=_at(secret, t + 5))
        auth.forget_code_failures("ana")
        assert auth.code_delays(t + 5) == {}
    later = T + module.CODE_MEMORY + 600
    for i in range(module.CODE_FREE - 1):
        with pytest.raises(SecondFactorWrong):
            auth.log_in("ana", PASSWORD, T + 60 + i, code=_wrong(secret, T + 60 + i))
    with pytest.raises(SecondFactorWrong):  # the fifth, a day later, is the first again
        auth.log_in("ana", PASSWORD, later, code=_wrong(secret, later))
    assert auth.log_in("ana", PASSWORD, later + 1, code=_at(secret, later + 1))


def test_ipv6_addresses_of_one_64_share_the_throttle() -> None:
    attempts = LoginAttempts()
    for i in range(5):
        with attempts.turn(f"2001:db8:1:2::{i + 1:x}", "ana") as failure:
            failure()
    with pytest.raises(Rejection) as e, attempts.turn("2001:db8:1:2:ffff::9", "ana"):
        pass
    assert e.value.status_code == 429
    with attempts.turn("2001:db8:1:3::1", "ana"):  # another /64
        pass
    # IPv4 seen through IPv6 is the IPv4 address, not one network with every IPv4 address inside
    for i in range(5):
        with attempts.turn(f"::ffff:192.0.2.{i + 1}", "ana") as failure:
            failure()
    with attempts.turn("::ffff:192.0.2.77", "ana"), attempts.turn("192.0.2.77", "ana") as failure:
        for _ in range(5):
            failure()
    with pytest.raises(Rejection), attempts.turn("::ffff:192.0.2.77", "ana"):
        pass
    with attempts.turn("not an address", "ana"), attempts.turn("fe80::1%eth0", "ana"):
        pass


def test_turning_it_on_or_off_closes_the_other_sessions(auth: Auth) -> None:
    mine, other = (auth.log_in("ana", PASSWORD, T) or "" for _ in range(2))
    secret, recovery = _enrol(auth, T, mine)
    assert auth.session(mine, T) and auth.session(other, T) is None  # the one that may belong to someone else
    t = T + 60
    other = auth.log_in("ana", PASSWORD, t, code=_at(secret, t)) or ""
    assert auth.session(other, t)
    auth.totp_disable("ana", mine, code=recovery[1], now=t)
    assert auth.session(mine, t) and auth.session(other, t) is None and not auth.has_totp("ana")
    # the reset at the command line closes them all
    _enrol(auth, t + 60, mine)
    assert auth.session(mine, t + 60)
    auth.totp_disable("ana", detail="command line")
    assert auth.session(mine, t + 60) is None and not auth.has_totp("ana")


def test_recovery_codes_however_they_are_typed(auth: Auth) -> None:
    _, recovery = _enrol(auth)
    t = T + 60
    bare = recovery[0].replace("-", "")
    assert auth.log_in("ana", PASSWORD, t, code=bare)  # without the hyphen
    assert auth.log_in("ana", PASSWORD, t, code=f"  {recovery[1][:5].upper()} {recovery[1][6:]} ")  # spaces, capitals
    assert auth.log_in("ana", PASSWORD, t, code=recovery[2].upper().replace("-", " - "))
    for used in (bare, recovery[0], "aaaaa-bbbbb", bare[:9], bare + "a"):  # spent, unknown or not one
        with pytest.raises(SecondFactorWrong):
            auth.log_in("ana", PASSWORD, t, code=used)
    assert auth.db.db.execute("SELECT count(*) FROM recovery_codes").fetchone()[0] == 7
    assert _audited(auth).count("recovery_code_used") == 3 and _notices(auth).count("notice_recovery_code_used") == 3


def test_no_secret_is_never_a_key(auth: Auth) -> None:
    """``str(None)`` is valid base32: a code made from it must open nothing."""
    public = totp.code("None", totp.counter_at(T))
    with auth.db.transaction():
        assert auth._factor("ana", public, T) == ("off", 0)
        assert auth._factor("nobody", public, T) == ("off", 0)
    assert auth.log_in("ana", PASSWORD, T, code=public)  # no factor: the code is ignored, as before
    _enrol(auth)
    with pytest.raises(SecondFactorWrong):
        auth.log_in("ana", PASSWORD, T + 60, code=totp.code("None", totp.counter_at(T + 60)))


def test_a_pending_secret_expires_and_a_new_one_replaces_it(auth: Auth) -> None:
    first = auth.totp_begin("ana", T)["secret"]
    second = auth.totp_begin("ana", T + 10)["secret"]
    assert first != second and _audited(auth).count("second_factor_begin") == 2
    with pytest.raises(OAWError) as e:  # only the last one counts
        auth.totp_confirm("ana", _at(first, T + 20), now=T + 20)
    assert e.value.args[0].code == "totp_code_wrong"
    late = T + 10 + module.PENDING_TTL + 1
    with pytest.raises(OAWError) as e:
        auth.totp_confirm("ana", _at(second, late), now=late)
    assert e.value.args[0].code == "totp_setup_expired" and not auth.has_totp("ana")
    # one written before the age was kept has no age: it is not trusted either
    auth.db.db.execute("UPDATE users SET totp_pending=? WHERE name='ana'", (second,))
    with pytest.raises(OAWError) as e:
        auth.totp_confirm("ana", _at(second, T + 20), now=T + 20)
    assert e.value.args[0].code == "totp_setup_expired"
    third = auth.totp_begin("ana", late)["secret"]
    assert len(auth.totp_confirm("ana", _at(third, late + module.PENDING_TTL), now=late + module.PENDING_TTL)) == 10
    with pytest.raises(OAWError):
        auth.totp_begin("ana", late)  # already on


def test_a_code_is_not_spent_if_the_session_cannot_be_created(auth: Auth, monkeypatch: pytest.MonkeyPatch) -> None:
    secret, recovery = _enrol(auth)
    t = T + 60

    def broken(now: int | None = None) -> None:
        raise sqlite3.OperationalError("disk full")

    with monkeypatch.context() as m:
        m.setattr(auth, "drop_expired_sessions", broken)
        for code in (_at(secret, t), recovery[0]):
            with pytest.raises(sqlite3.OperationalError):
                auth.log_in("ana", PASSWORD, t, code=code)
    assert auth.db.db.execute("SELECT count(*) FROM recovery_codes").fetchone()[0] == 10
    assert "recovery_code_used" not in _audited(auth)
    assert auth.log_in("ana", PASSWORD, t, code=_at(secret, t)) and auth.log_in("ana", PASSWORD, t, code=recovery[0])
    # and if the password changed while the code was being checked, nothing is spent either
    real = auth.verify
    monkeypatch.setattr(auth, "verify", lambda name, password: (real(name, password) or "") + "00")
    assert auth.log_in("ana", PASSWORD, t + 30, code=recovery[1]) is None
    assert auth.db.db.execute("SELECT count(*) FROM recovery_codes").fetchone()[0] == 9


def test_changing_the_password_or_leaving_keeps_the_factor(auth: Auth) -> None:
    secret, _ = _enrol(auth)
    auth.add_user("boss", PASSWORD, "admin")
    auth.change_password("ana", "another really long one")
    auth.update_user("ana", active=False)
    auth.update_user("ana", active=True)
    t = T + 60
    with pytest.raises(SecondFactorNeeded):  # a new password alone, set by whoever, does not get in
        auth.log_in("ana", "another really long one", t)
    assert auth.log_in("ana", "another really long one", t, code=_at(secret, t))


# --- through the server ---------------------------------------------------------------


def _turn_on(n: Any) -> tuple[str, list[str]]:
    secret = n.post("/api/my-totp/begin", {"password": PASSWORD})[1]["secret"]
    return secret, n.post("/api/my-totp/confirm", {"code": _now_code(secret)})[1]["recovery_codes"]


def _free_wrong(secret: str) -> str:
    return _wrong(secret, int(module.time.time()))


def test_wrong_codes_from_another_address_meet_the_same_limit(soc: SetupSession) -> None:  # noqa: F811
    secret, recovery = _turn_on(soc.nav("ana"))
    api = soc.soc.api
    for _ in range(5):
        status, r = soc.nav().post("/api/login", BODY | {"code": _free_wrong(secret)})
        assert status == 401 and r["code"] == "totp_code_wrong"
    api.attempts.forget("ana")  # what a new address is to the throttle per address: nothing known about it
    # the first wait is two seconds, which a slow machine spends on the password alone: the clock is stopped
    status, r = soc.nav().post("/api/login", BODY | {"code": _now_code(secret, 1)})
    assert status == 429 and r["code"] == "totp_too_many"
    admin = soc.nav("admin")
    ana = next(u for u in admin.get("/api/users")[1]["users"] if u["name"] == "ana")
    assert ana["locked"] and ana["locked_until"] > module.time.time()
    # a recovery code still gets the real user in, and an administrator can clear the wait
    assert soc.nav().post("/api/login", BODY | {"code": recovery[0]})[0] == 200
    assert soc.nav().post("/api/login", BODY | {"code": _now_code(secret, 1)})[0] == 429
    assert admin.post("/api/users/ana", {"unlock": True})[0] == 200
    assert soc.nav().post("/api/login", BODY | {"code": _now_code(secret, 1)})[0] == 200
    record = admin.get("/api/audit")[1]["administration"]
    failed = [x for x in record if x["action"] == "second_factor_failed"]
    assert len(failed) == 5 and {x["object"] for x in failed} == {"user:ana"}
    db = soc.db()
    try:
        codes = [n["message"]["code"] for n in db.unsent_notices()]
    finally:
        db.close()
    assert "notice_second_factor_guessing" in codes and "notice_recovery_code_used" in codes


def test_a_wrong_password_in_begin_and_disable_counts_as_a_failed_attempt(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    for _ in range(5):
        assert ana.post("/api/my-totp/begin", {"password": "not this one at all"})[0] == 422
    assert ana.post("/api/my-totp/begin", {"password": PASSWORD})[0] == 429
    assert ana.post("/api/my-totp/disable", {"password": PASSWORD, "code": "000000"})[0] == 429
    assert ana.get("/api/session")[0] == 200


def test_wrong_codes_in_confirm_reach_the_delay(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    secret = ana.post("/api/my-totp/begin", {"password": PASSWORD})[1]["secret"]
    for _ in range(5):
        assert ana.post("/api/my-totp/confirm", {"code": _free_wrong(secret)})[0] == 422
    assert ana.post("/api/my-totp/confirm", {"code": _now_code(secret)})[0] == 429


def test_sessions_open_before_are_closed_through_the_server(soc: SetupSession) -> None:  # noqa: F811
    ana, other = soc.nav("ana"), soc.nav("ana")
    _, recovery = _turn_on(ana)
    assert ana.get("/api/session")[0] == 200 and other.get("/api/session")[0] == 401
    other.post("/api/login", BODY | {"code": recovery[0]})
    assert other.get("/api/session")[0] == 200
    assert ana.post("/api/my-totp/disable", {"password": PASSWORD, "code": recovery[1]})[0] == 200
    assert ana.get("/api/session")[1]["totp"] is False and other.get("/api/session")[0] == 401
    db = soc.db()
    try:
        codes = [n["message"]["code"] for n in db.unsent_notices()]
    finally:
        db.close()
    assert "notice_second_factor_off" in codes


def test_two_logins_at_once_with_the_same_code(soc: SetupSession) -> None:  # noqa: F811
    secret, _ = _turn_on(soc.nav("ana"))
    code, results, ready = _now_code(secret, 1), list[int](), threading.Barrier(4)

    def enter() -> None:
        ready.wait()
        results.append(soc.nav().post("/api/login", BODY | {"code": code})[0])

    threads = [threading.Thread(target=enter) for _ in range(4)]
    for x in threads:
        x.start()
    for x in threads:
        x.join()
    assert sorted(results) == [200, 401, 401, 401]


def test_nothing_secret_in_the_audit_the_log_or_the_answers(soc: SetupSession, caplog: Any) -> None:  # noqa: F811
    caplog.set_level(logging.DEBUG)
    ana, admin = soc.nav("ana"), soc.nav("admin")
    secret, recovery = _turn_on(ana)
    wrong = _free_wrong(secret)
    assert soc.nav().post("/api/login", BODY | {"code": wrong})[0] == 401
    fresh = _now_code(secret, 1)
    assert soc.nav().post("/api/login", BODY | {"code": fresh})[0] == 200
    assert soc.nav().post("/api/login", BODY | {"code": recovery[0]})[0] == 200
    seen = json.dumps([ana.get("/api/session")[1], admin.get("/api/users")[1]])
    assert ana.post("/api/my-totp/disable", {"password": PASSWORD, "code": recovery[1]})[0] == 200
    db = soc.db()
    try:
        rows = [tuple(f) for f in db.db.execute("SELECT user, action, object, detail, data FROM admin_audit")]
        hashes = [f[0] for f in db.db.execute("SELECT code_hash FROM recovery_codes")]
        notices = json.dumps(db.unsent_notices())
    finally:
        db.close()
    actions = [r[1] for r in rows]
    for action in ("second_factor_begin", "second_factor_on", "second_factor_failed", "recovery_code_used", "second_factor_off"):  # fmt: skip
        assert action in actions, action
    everything = json.dumps(rows) + caplog.text + notices + seen
    for hidden in (secret, wrong, fresh, *recovery, *hashes, "totp_secret", "totp_pending", "code_hash"):
        assert hidden not in everything, hidden


def test_reset_at_the_command_line(tmp_path: Path, capsys: Any) -> None:
    f = tmp_path / "c.toml"
    f.write_text(f'mode = "soc"\ndatabase = "{tmp_path}/s.db"\n')
    db = Store(tmp_path / "s.db")
    auth = Auth(db)
    auth.add_user("ana", PASSWORD, "analyst")
    secret, _ = _enrol(auth, int(module.time.time()))
    token = auth.log_in("ana", PASSWORD, code=_now_code(secret, 1)) or ""
    assert main(["-c", str(f), "users", "totp-reset", "nobody"]) == 2 and "nobody" in capsys.readouterr().err
    assert auth.has_totp("ana") and auth.session(token)
    assert main(["-c", str(f), "users", "totp-reset", "ana"]) == 0
    assert not auth.has_totp("ana") and auth.session(token) is None
    assert "notice_second_factor_reset" in _notices(auth)
    last = db.db.execute("SELECT action, detail FROM admin_audit ORDER BY id DESC LIMIT 1").fetchone()
    assert tuple(last) == ("second_factor_off", "command line")
    assert auth.log_in("ana", PASSWORD)
    db.close()


def test_from_schema_9(tmp_path: Path) -> None:
    """A database written by the code before the second factor: the login is the same and the factor can be turned on."""
    path = tmp_path / "v.db"
    old = sqlite3.connect(path)
    old.executescript((Path(__file__).parent / "data" / "base_schema_9.sql").read_text())
    assert old.execute("PRAGMA user_version").fetchone()[0] == 9
    old.close()
    db, new = Store(path), Store(tmp_path / "n.db")
    try:
        assert db.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA
        for table in ("users", "recovery_codes"):
            q = f"PRAGMA table_info({table})"
            assert {c["name"] for c in db.db.execute(q)} == {c["name"] for c in new.db.execute(q)}
        row = db.db.execute(
            "SELECT totp_secret, totp_pending, totp_last, failures FROM users WHERE name='ana'"
        ).fetchone()
        assert tuple(row) == (None, None, -1, 0)
        auth = Auth(db)
        assert auth.log_in("ana", PASSWORD, T)
        secret, _ = _enrol(auth)
        with pytest.raises(SecondFactorNeeded):
            auth.log_in("ana", PASSWORD, T + 60)
        assert auth.log_in("ana", PASSWORD, T + 60, code=_at(secret, T + 60))
    finally:
        db.close()
        new.close()
