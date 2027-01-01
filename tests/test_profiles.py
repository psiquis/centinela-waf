"""Access profiles: a named set of tenants that gives its role and tenants to whoever has it."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from oaw.auth import Auth
from oaw.errors import ConfigError, NotFoundError, OAWError
from oaw.inventory import Inventory
from oaw.secrets_cleanup import purge_tenant
from oaw.server import Soc, prepare_demo
from oaw.store import Store
from tests.test_server import SetupSession

PASSWORD = "a really long password"


@pytest.fixture
def db(tmp_path: Path) -> Store:
    a = Store(tmp_path / "s.db")
    inv = Inventory(a)
    for tenant in ("acme", "globex", "initech"):
        inv.add_tenant(tenant, tenant.title())
    return a


@pytest.fixture
def auth(db: Store) -> Auth:
    return Auth(db)


def test_who_has_the_profile_gets_its_role_and_tenants_and_follows_its_changes(auth: Auth) -> None:
    x = auth.add_profile("  Retail   SOC ", "analyst", ["globex", "acme"])
    assert (x.name, x.tenants) == ("Retail SOC", ("acme", "globex"))
    u = auth.add_user("tech", PASSWORD, profiles=[x.id])
    assert u.profiles == (x.id,) and u.visible_tenants() == ("acme", "globex") and u.can("decide", "acme")
    assert not u.can("view", "initech") and not u.can("administer")
    token = auth.log_in("tech", PASSWORD)
    assert token

    auth.update_profile(x.id, role="read-only", tenants=["initech"])
    now = auth.session(token)  # the open session has the new access on its next request
    assert now and now.visible_tenants() == ("initech",) and not now.can("decide", "initech")
    assert not now.can("view", "acme")


def test_what_comes_from_a_profile_is_not_changed_by_hand(auth: Auth) -> None:
    x = auth.add_profile("Retail", "analyst", ["acme"])
    auth.add_user("tech", PASSWORD, profiles=[x.id])
    for change in ({"role": "admin"}, {"tenants": ["globex"]}):
        with pytest.raises(ConfigError, match="profile"):
            auth.update_user("tech", **change)  # type: ignore[arg-type]
    with pytest.raises(ConfigError, match="profile"):
        auth.add_user("other", PASSWORD, "admin", profiles=[x.id])
    kept = auth.update_user("tech", profiles=[])  # taking it away changes nothing else
    assert (kept.role, kept.tenants, kept.profiles) == ("analyst", ("acme",), ())
    auth.update_profile(x.id, tenants=["globex"])
    assert auth.user("tech").tenants == ("acme",)  # no longer follows it


def test_profiles_never_make_administrators_and_are_validated(auth: Auth) -> None:
    with pytest.raises(ConfigError, match="analyst"):
        auth.add_profile("Bosses", "admin", [])
    with pytest.raises(ConfigError, match="does not exist"):
        auth.add_profile("Ghost", "analyst", ["nobody"])
    with pytest.raises(ConfigError, match="between"):
        auth.add_profile("   ", "analyst", [])
    auth.add_profile("Retail", "analyst", [])
    with pytest.raises(OAWError, match="already"):
        auth.add_profile("retail", "read-only", [])
    with pytest.raises(NotFoundError):
        auth.add_user("tech", PASSWORD, profiles=["pffffffff"])
    auth.add_user("boss", PASSWORD, "admin")
    x = auth.profiles()[0]
    with pytest.raises(OAWError, match="last active administrator"):
        auth.update_user("boss", profiles=[x.id])


def test_a_profile_in_use_cannot_be_removed(auth: Auth) -> None:
    x = auth.add_profile("Retail", "analyst", ["acme"])
    auth.add_user("tech", PASSWORD, profiles=[x.id])
    with pytest.raises(OAWError, match="tech"):
        auth.remove_profile(x.id)
    auth.disable("tech")
    auth.remove_profile(x.id)
    assert not auth.profiles() and auth.user("tech").profiles == ()


def test_purging_a_tenant_takes_it_out_of_the_profiles(db: Store, auth: Auth, tmp_path: Path) -> None:
    x = auth.add_profile("Retail", "analyst", ["acme", "globex"])
    auth.add_user("tech", PASSWORD, profiles=[x.id])
    path = tmp_path / "oaw.toml"
    path.write_text('mode = "soc"\n', encoding="utf-8")
    from oaw.config import load

    purge_tenant(db, load(path, {}), tmp_path / "secrets.env", "acme", "boss")
    assert auth.profile(x.id).tenants == ("globex",) and auth.user("tech").tenants == ("globex",)
    Inventory(db).add_tenant("acme", "Another company with the same identifier")
    auth.update_profile(x.id, name="Retail 2")
    assert not auth.user("tech").can("view", "acme")


def test_a_database_of_schema_13_gets_profiles(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    Store(path).close()
    old = sqlite3.connect(path)
    old.executescript(
        "DROP TABLE profiles; ALTER TABLE users DROP COLUMN profiles; ALTER TABLE users DROP COLUMN readonly; PRAGMA user_version=13;"
    )
    old.close()
    auth = Auth(Store(path))
    assert not auth.profiles()
    assert auth.add_user("ana", PASSWORD, "analyst").profiles == ()


def test_several_profiles_give_a_role_per_tenant(auth: Auth) -> None:
    work = auth.add_profile("Work", "analyst", ["acme"])
    watch = auth.add_profile("Watch", "read-only", ["globex"])
    u = auth.add_user("tech", PASSWORD, profiles=[work.id, watch.id])
    assert (u.role, u.tenants, u.read_only) == ("analyst", ("acme", "globex"), ("globex",))
    assert u.can("decide", "acme") and u.serves("acme")
    assert u.can("view", "globex") and not u.can("decide", "globex") and not u.serves("globex")
    # the same tenant with the same role in two profiles is one thing
    more = auth.add_profile("More", "analyst", ["acme", "initech"])
    assert auth.update_user("tech", profiles=[work.id, watch.id, more.id]).tenants == ("acme", "globex", "initech")
    # without profiles there is one role: it has to be said, and nothing is widened
    with pytest.raises(ConfigError, match="mixes"):
        auth.update_user("tech", profiles=[])
    one = auth.update_user("tech", profiles=[], role="read-only")
    assert one.read_only == () and not one.can("decide", "acme")


def test_one_tenant_never_gets_two_roles(auth: Auth) -> None:
    work = auth.add_profile("Work", "analyst", ["acme"])
    watch = auth.add_profile("Watch", "read-only", ["acme", "globex"])
    with pytest.raises(OAWError, match="two roles on Acme: one from the profile Watch and another from Work"):
        auth.add_user("tech", PASSWORD, profiles=[work.id, watch.id])
    auth.update_profile(watch.id, tenants=["globex"])
    auth.add_user("tech", PASSWORD, profiles=[work.id, watch.id])
    # nor by changing a profile that somebody already combines with another: nothing of it is saved
    with pytest.raises(OAWError, match="tech would have two roles"):
        auth.update_profile(watch.id, tenants=["acme", "globex"])
    assert auth.profile(watch.id).tenants == ("globex",) and auth.user("tech").read_only == ("globex",)


def test_removing_says_who_has_it_and_leaves_removed_users_no_wider(auth: Auth) -> None:
    work = auth.add_profile("Work", "analyst", ["acme"])
    watch = auth.add_profile("Watch", "read-only", ["globex"])
    for name in ("eva", "leo"):
        auth.add_user(name, PASSWORD, profiles=[work.id, watch.id])
    with pytest.raises(OAWError, match="in use by eva, leo:"):
        auth.remove_profile(watch.id)
    auth.disable("eva")
    auth.disable("leo")
    auth.remove_profile(watch.id)
    assert auth.user("eva").tenants == ("acme",) and auth.user("eva").read_only == ()


@pytest.fixture
def soc(tmp_path: Path) -> Iterator[SetupSession]:
    path, account, keys = prepare_demo(tmp_path, by_window=60)
    server = Soc(path, ("127.0.0.1", 0), account=account)
    server.start_up()
    try:
        yield SetupSession(server, keys, tmp_path)
    finally:
        server.halt()


def test_profiles_through_the_api(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    status, made = admin.post("/api/profiles", {"name": "Retail", "role": "analyst", "tenants": ["acme"]})
    assert status == 200
    ident = made["id"]
    assert admin.post("/api/users", {"name": "tech", "password": PASSWORD, "profiles": [ident]})[0] == 200
    tech = soc.nav().log_in("tech", PASSWORD)
    assert [c["id"] for c in tech.get("/api/tenants")[1]["tenants"]] == ["acme"]
    for path in ("/api/profiles", "/api/users"):
        assert tech.get(path)[0] == 403
    assert tech.post(f"/api/profiles/{ident}", {"tenants": ["acme", "globex"]})[0] == 403
    assert soc.nav("ana").post("/api/profiles", {"name": "x", "role": "analyst"})[0] == 403

    assert admin.post(f"/api/profiles/{ident}", {"tenants": ["globex"]})[0] == 200
    assert [c["id"] for c in tech.get("/api/tenants")[1]["tenants"]] == ["globex"]
    listed = admin.get("/api/profiles")[1]["profiles"]
    assert listed == [{"id": ident, "name": "Retail", "role": "analyst", "tenants": ["globex"], "users": ["tech"]}]
    assert next(u for u in admin.get("/api/users")[1]["users"] if u["name"] == "tech")["profiles"] == [ident]

    assert admin.post("/api/users/tech", {"tenants": ["acme"]})[0] == 422
    assert admin.post(f"/api/profiles/{ident}/remove")[0] == 422
    assert admin.post("/api/users/tech", {"profiles": [], "role": "read-only", "tenants": []})[0] == 200
    assert admin.post(f"/api/profiles/{ident}/remove")[0] == 200
    assert admin.post(f"/api/profiles/{ident}/remove")[0] == 404


def test_mixed_roles_are_decided_tenant_by_tenant_in_the_console(soc: SetupSession) -> None:
    admin = soc.nav("admin")
    ids = [
        admin.post("/api/profiles", {"name": name, "role": role, "tenants": [tenant]})[1]["id"]
        for name, role, tenant in (("Work", "analyst", "acme"), ("Watch", "read-only", "globex"))
    ]
    assert admin.post("/api/users", {"name": "tech", "password": PASSWORD, "profiles": ids})[0] == 200
    tech = soc.nav().log_in("tech", PASSWORD)
    session = tech.get("/api/session")[1]
    assert {c["id"]: c["decide"] for c in session["tenants"]} == {"acme": True, "globex": False}
    window = {"hours": 1, "reason": "new version"}
    assert tech.post("/api/tenants/globex/services/blog/deployments", window)[0] == 403
    assert tech.post("/api/tenants/acme/services/shop/deployments", window)[0] == 200


def test_the_single_profile_of_an_unreleased_build_is_kept(tmp_path: Path) -> None:
    path = tmp_path / "soc.db"
    db = Store(path)
    Inventory(db).add_tenant("acme", "Acme")
    accounts = Auth(db)
    profile = accounts.add_profile("Night", "analyst", ["acme"])
    accounts.add_user("marta", PASSWORD, profiles=[profile.id])
    db.db.close()
    raw = sqlite3.connect(path)  # as that build left it: one column, one id
    raw.execute("ALTER TABLE users ADD COLUMN profile TEXT")
    raw.execute("UPDATE users SET profile=?, profiles='[]' WHERE name='marta'", (profile.id,))
    raw.execute("PRAGMA user_version = 14")
    raw.commit()
    raw.close()
    accounts = Auth(Store(path))
    marta = accounts.user("marta")
    assert marta.profiles == (profile.id,) and marta.tenants == ("acme",)
    with pytest.raises(OAWError, match="marta"):
        accounts.remove_profile(profile.id)
