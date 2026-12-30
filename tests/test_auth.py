from __future__ import annotations

import hashlib
import threading
from pathlib import Path
from typing import Any

import pytest

from centinela import auth as module
from centinela.auth import Auth, User
from centinela.errors import CentinelaError, ConfigError, NotFoundError
from centinela.inventory import Inventory
from centinela.store import Store

PASSWORD = "a really long password"
T = 1_800_000_000


@pytest.fixture
def db(tmp_path: Path) -> Store:
    a = Store(tmp_path / "s.db")
    inv = Inventory(a)
    inv.add_tenant("acme", "ACME")
    inv.add_tenant("globex", "Globex")
    return a


@pytest.fixture
def auth(db: Store) -> Auth:
    x = Auth(db)
    x.add_user("ana", PASSWORD, "analyst", ["acme"])
    return x


def test_short_password_and_invalid_data(auth: Auth) -> None:
    with pytest.raises(ConfigError, match="12"):
        auth.add_user("luis", "a" * 11, "read-only")
    with pytest.raises(ConfigError, match="12"):
        auth.change_password("ana", "short")
    with pytest.raises(ConfigError, match="role"):
        auth.add_user("luis", PASSWORD, "root")
    with pytest.raises(ConfigError, match="does not exist"):
        auth.add_user("luis", PASSWORD, "analyst", ["nobody"])
    with pytest.raises(ConfigError, match="list"):
        auth.add_user("luis", PASSWORD, "analyst", "acme")
    for name in ("centinela", "Luis", "", "a b"):
        with pytest.raises(ConfigError, match="name"):
            auth.add_user(name, PASSWORD, "admin")
    with pytest.raises(CentinelaError, match="already exists"):
        auth.add_user("ana", PASSWORD, "admin")
    with pytest.raises(NotFoundError):
        auth.change_password("nobody", PASSWORD)
    boss = auth.add_user("boss", PASSWORD, "admin", ["acme"])  # the ones they look after
    assert boss.visible_tenants() is None and boss.serves("acme") and not boss.serves("globex")


def test_format_and_token_not_stored_in_plain_text(auth: Auth, tmp_path: Path) -> None:
    token = auth.log_in("ana", PASSWORD, T)
    assert token and len(token) >= 40
    key = auth.db.db.execute("SELECT password_hash FROM users").fetchone()[0]
    assert key.startswith("scrypt$131072$8$1$") and len(key.split("$")) == 6
    assert (
        auth.db.db.execute("SELECT token_hash FROM sessions").fetchone()[0]
        == hashlib.sha256(token.encode()).hexdigest()
    )
    raw = b"".join(f.read_bytes() for f in tmp_path.glob("s.db*"))
    assert token.encode() not in raw and PASSWORD.encode() not in raw


def test_session_expires_after_12_hours(auth: Auth) -> None:
    token = auth.log_in("ana", PASSWORD, T)
    assert token
    assert auth.session(token, T + 12 * 3600 - 1) == User("ana", "analyst", ("acme",))
    assert auth.session(token, T + 12 * 3600) is None
    assert auth.session("other", T) is None
    auth.sanitize(T + 12 * 3600)
    assert auth.db.db.execute("SELECT count(*) FROM sessions").fetchone()[0] == 0


def test_logout_password_change_and_disable_close_sessions(auth: Auth) -> None:
    one_item, two = auth.log_in("ana", PASSWORD, T), auth.log_in("ana", PASSWORD, T)
    assert one_item and two and one_item != two
    auth.log_out(one_item)
    assert auth.session(one_item, T) is None and auth.session(two, T)
    auth.change_password("ana", "another, different one")
    assert auth.session(two, T) is None
    assert auth.log_in("ana", PASSWORD, T) is None
    three = auth.log_in("ana", "another, different one", T)
    assert three
    auth.disable("ana")
    assert auth.session(three, T) is None and auth.log_in("ana", "another, different one", T) is None
    assert not auth.user("ana").active


def test_lockout_after_five_failures(auth: Auth) -> None:
    for _ in range(4):
        assert auth.log_in("ana", "mala mala mala", T) is None
    assert auth.log_in("ana", PASSWORD, T)  # getting it right resets the count
    for _ in range(5):
        assert auth.log_in("ana", "mala mala mala", T) is None
    assert auth.log_in("ana", PASSWORD, T + 15 * 60 - 1) is None
    assert auth.log_in("ana", PASSWORD, T + 15 * 60)


def test_changing_the_password_lifts_the_lockout(auth: Auth) -> None:
    for _ in range(5):
        auth.log_in("ana", "mala mala mala", T)
    auth.change_password("ana", "another, different one")
    assert auth.log_in("ana", "another, different one", T)


def test_concurrent_attempts_do_not_exceed_the_limit(auth: Auth, tmp_path: Path, monkeypatch: Any) -> None:
    checked: list[str] = []
    original = module._matches

    def tally(key: str, saved: str) -> bool:
        if saved != module._FILLER:
            checked.append(key)
        return original(key, saved)

    monkeypatch.setattr(module, "_matches", tally)

    def test_run() -> None:
        a = Store(tmp_path / "s.db")
        Auth(a).log_in("ana", "mala mala mala", T)
        a.close()

    thread_list = [threading.Thread(target=test_run) for _ in range(12)]
    for h in thread_list:
        h.start()
    for h in thread_list:
        h.join()
    assert len(checked) == 5


def test_unknown_user_does_the_same_hashing(auth: Auth, monkeypatch: Any) -> None:
    calls: list[tuple[int, int, int]] = []
    original = module._scrypt

    def tally(key: str, shift_list: bytes, n: int, r: int, p: int) -> bytes:
        calls.append((n, r, p))
        return original(key, shift_list, n, r, p)

    monkeypatch.setattr(module, "_scrypt", tally)
    auth.add_user("remove", PASSWORD, "read-only")
    auth.disable("remove")
    for _ in range(5):
        auth.log_in("ana", "mala mala mala", T)
    for name in ("ana", "nobody", "Nombre Imposible\ud800", "remove"):  # locked, non-existent, odd and removed
        calls.clear()
        assert auth.log_in(name, PASSWORD, T) is None
        assert calls == [(2**17, 8, 1)]


def test_odd_inputs(auth: Auth) -> None:
    assert auth.log_in("ana", "\ud800" * 20, T) is None
    assert auth.log_in("ana", "a" * 100_000, T) is None
    assert auth.session("\ud800", T) is None


@pytest.mark.parametrize(("role", "view", "decide_on", "external", "administer"), [
    ("admin", True, True, True, True), ("analyst", True, True, False, False), ("read-only", True, False, False, False),
])  # fmt: skip
def test_permissions(role: str, view: bool, decide_on: bool, external: bool, administer: bool) -> None:
    u = User("u", role, ("acme",))
    assert u.can("view", "acme") is view and u.can("decide", "acme") is decide_on
    assert u.can("view", "globex") is external and u.can("administer") is administer
    assert u.visible_tenants() == (None if role == "admin" else ("acme",))
    deactivated = User("u", role, ("acme",), active=False)
    assert not deactivated.can("view", "acme") and deactivated.visible_tenants() == ()
    with pytest.raises(ValueError, match="unknown"):
        u.can("delete", "acme")


def test_update_user(auth: Auth) -> None:
    token = auth.log_in("ana", PASSWORD, T)
    assert token
    auth.update_user("ana", role="read-only", tenants=["globex"])
    assert auth.session(token, T) == User("ana", "read-only", ("globex",))  # valid from now on
    with pytest.raises(ConfigError, match="role"):
        auth.update_user("ana", role="other")
    auth.disable("ana")
    auth.update_user("ana", active=True)
    assert auth.session(token, T) is None and auth.log_in("ana", PASSWORD, T)
    assert [u.name for u in auth.users()] == ["ana"]
