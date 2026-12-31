"""The second factor is optional: each user turns it on for themselves, and nothing forces it."""

import time

from oaw import totp
from oaw.auth import Auth
from tests.test_server import PASSWORD, SetupSession, soc  # noqa: F401  (the fixture)


def _now_code(secret: str, shift: int = 0) -> str:
    return totp.code(secret, totp.counter_at(time.time()) + shift)


def test_without_a_second_factor_the_login_is_the_same_as_always(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    assert ana.get("/api/session")[1]["totp"] is False
    # a code nobody asked for does not get in the way
    assert soc.nav().post("/api/login", {"user": "ana", "password": PASSWORD, "code": "123456"})[0] == 200


def test_turning_it_on_asks_for_the_password_and_a_code(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    assert ana.post("/api/my-totp/begin", {"password": "not this one at all"})[0] == 401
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
    recovery = ana.post("/api/my-totp/confirm", {"code": _now_code(secret)})[1]["recovery_codes"]
    body = {"user": "ana", "password": PASSWORD}
    status, r = soc.nav().post("/api/login", body)
    assert status == 401 and r["code"] == "totp_required"
    # a wrong password says nothing about the second factor
    status, r = soc.nav().post("/api/login", {"user": "ana", "password": "not this one at all"})
    assert status == 401 and r["code"] == "bad_credentials"
    assert soc.nav().post("/api/login", body | {"code": "000000"})[1]["code"] == "bad_credentials"
    # the code that confirmed the set-up was already used: the next step is needed
    assert soc.nav().post("/api/login", body | {"code": _now_code(secret)})[0] == 401
    fresh = _now_code(secret, 1)
    assert soc.nav().post("/api/login", body | {"code": fresh})[0] == 200
    assert soc.nav().post("/api/login", body | {"code": fresh})[0] == 401  # not twice
    # a recovery code gets in once
    assert soc.nav().post("/api/login", body | {"code": recovery[0].upper()})[0] == 200
    assert soc.nav().post("/api/login", body | {"code": recovery[0]})[0] == 401


def test_turning_it_off(soc: SetupSession) -> None:  # noqa: F811
    ana = soc.nav("ana")
    secret = ana.post("/api/my-totp/begin", {"password": PASSWORD})[1]["secret"]
    ana.post("/api/my-totp/confirm", {"code": _now_code(secret)})
    assert ana.post("/api/my-totp/disable", {"password": "not this one at all"})[0] == 401
    assert ana.post("/api/my-totp/disable", {"password": PASSWORD})[0] == 200
    assert soc.nav().post("/api/login", {"user": "ana", "password": PASSWORD})[0] == 200
    db = soc.db()
    try:
        assert db.db.execute("SELECT count(*) FROM recovery_codes").fetchone()[0] == 0
        # an administrator at the command line can do the same for someone who lost the device
        secret = Auth(db).totp_begin("ana")["secret"]
        Auth(db).totp_confirm("ana", _now_code(secret))
        assert Auth(db).has_totp("ana")
        Auth(db, "console").totp_disable("ana")
        assert not Auth(db).has_totp("ana")
    finally:
        db.close()
