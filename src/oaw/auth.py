"""Users, passwords, sessions and permissions of SOC mode."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, replace

from oaw import totp
from oaw.errors import ConfigError, NotFoundError, OAWError
from oaw.messages import item, msg
from oaw.store import Store

ROLES = ("admin", "analyst", "read-only")
PROFILE_ROLES = ("analyst", "read-only")  # being an administrator is given person by person, never by a profile
MAX_PROFILE_NAME = 60
ACTIONS = ("view", "decide", "administer")
USERNAME = re.compile(r"[a-z0-9][a-z0-9._@-]{0,63}")
RESERVED = {"oaw", "console"}  # they sign in the audit log what no user does
MIN_PASSWORD, MAX_PASSWORD = 12, 1_024
SESSION_TTL = 12 * 3_600
TOKEN_PREFIX = "oaw_"
TOKEN_SCOPES = ("read", "decide")  # read: only GET; decide: also what the owner may decide on alerts
TOKEN_DAYS, MAX_TOKEN_DAYS = 90, 365
MAX_TOKENS = 20  # in force per user
MAX_TOKEN_NAME = 100
_N, _R, _P = 2**17, 8, 1
# each computation asks for 128 MB: without a cap, many attempts at once exhaust the memory
_HASHING = threading.BoundedSemaphore(2)
# wrong codes that came with the right password, counted per account whatever the address
CODE_FREE, CODE_WAIT_MAX, CODE_MEMORY = 5, 15 * 60, 24 * 3_600
PENDING_TTL = 15 * 60  # a set-up left half way is not confirmed later with only a session


@dataclass(frozen=True)
class User:
    name: str
    role: str
    tenants: tuple[str, ...] = ()
    active: bool = True
    token: str = ""  # the id of the API token the request came with; empty for a person in a session
    scope: str = ""  # of that token
    profiles: tuple[str, ...] = ()  # ids of the access profiles that give them their role and tenants
    read_only: tuple[str, ...] = ()  # of an analyst with profiles, the tenants where they only read

    def can(self, action: str, tenant: str | None = None) -> bool:
        """The only place where it is decided what each one can do."""
        if action not in ACTIONS:
            raise ValueError(f"unknown action: {action}")
        if not self.active:
            return False
        # a token is its owner with less: it never administers, and decides only if it was created for that
        if self.token and (action == "administer" or (action == "decide" and self.scope != "decide")):
            return False
        if self.role == "admin":
            return True
        if action == "administer" or tenant not in self.tenants:
            return False
        return action == "view" or (self.role == "analyst" and tenant not in self.read_only)

    def serves(self, tenant: str) -> bool:
        """Whether they are among those who handle that tenant. An administrator sees everything, but that does not mean they serve it."""
        if not self.active or self.role == "read-only" or tenant in self.read_only:
            return False
        return tenant in self.tenants

    def visible_tenants(self) -> tuple[str, ...] | None:
        """To filter queries: None means "all"."""
        if not self.active:
            return ()
        return None if self.role == "admin" else self.tenants


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    # surrogatepass: odd text arriving through JSON is a wrong password, not a program failure
    with _HASHING:
        data = password.encode("utf-8", "surrogatepass")
        return hashlib.scrypt(data, salt=salt, n=n, r=r, p=p, maxmem=256 * 1024 * 1024)


def _hash(password: str) -> str:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ConfigError(msg("password_length", minimum=MIN_PASSWORD, maximum=MAX_PASSWORD))
    salt = secrets.token_bytes(16)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${_scrypt(password, salt, _N, _R, _P).hex()}"


def _strong(name: str, password: str) -> None:
    """Length is what counts, but not when it is one short piece over and over, or the user name."""
    low = password.lower()
    repeated = any(low == (low[:n] * len(low))[: len(low)] for n in range(1, 5))
    person = name.lower().partition("@")[0]
    if repeated or len(set(low)) < 5 or (len(person) >= 3 and person in low):
        raise ConfigError(msg("password_weak"))


def _matches(password: str, saved: str) -> bool:
    _, n, r, p, salt, expected = saved.split("$")
    return hmac.compare_digest(_scrypt(password, bytes.fromhex(salt), int(n), int(r), int(p)), bytes.fromhex(expected))


# computed against this when there is no user, so that answering costs the same
_FILLER = f"scrypt${_N}${_R}${_P}${'00' * 16}${'00' * 64}"


def _fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


class SecondFactorNeeded(Exception):
    """The password was right and the user has a second factor: the code is missing."""


class SecondFactorWrong(Exception):
    """The password was right and the code was not: the password may be in someone else's hands."""


class SecondFactorDelayed(Exception):
    """Too many wrong codes for this account: codes of the app are not looked at until ``until``."""

    def __init__(self, until: int):
        super().__init__(until)
        self.until = until


def _recovery(code: str) -> str:
    """A recovery code as it was issued, however it was typed (upper case, spaces, no hyphen); empty if it is not one."""
    text = re.sub(r"[\s-]", "", code).lower()
    return f"{text[:5]}-{text[5:]}" if re.fullmatch(r"[a-z2-7]{10}", text) else ""


_PASSED = ("off", "ok", "recovery")


def _refuse(state: str, until: int) -> None:
    if state == "missing":
        raise SecondFactorNeeded
    if state == "wrong":
        raise SecondFactorWrong
    if state == "wait":
        raise SecondFactorDelayed(until)


def _user(f: sqlite3.Row) -> User:
    return User(
        f["name"],
        f["role"],
        tuple(json.loads(f["tenants"])),
        bool(f["active"]),
        profiles=tuple(json.loads(f["profiles"])),
        read_only=tuple(json.loads(f["readonly"])),
    )


@dataclass(frozen=True)
class Profile:
    """A named set of tenants and what can be done with them. A user may have several, as long as no tenant gets
    two roles. What they add up to is written in each user when assigned and every time a profile changes."""

    id: str
    name: str
    role: str
    tenants: tuple[str, ...]


def _profile(f: sqlite3.Row) -> Profile:
    return Profile(f["id"], f["name"], f["role"], tuple(json.loads(f["tenants"])))


@dataclass(frozen=True)
class ApiToken:
    """What is kept of a token. The token itself is not: only its SHA-256."""

    id: str
    user: str
    name: str
    scope: str
    created: int
    expires: int
    last_used: int | None
    last_ip: str
    revoked: int | None

    def state(self, now: int | None = None) -> str:
        t = int(time.time()) if now is None else now
        return "revoked" if self.revoked is not None else "expired" if self.expires <= t else "active"


_TOKEN_COLUMNS = "id, user, name, scope, created, expires, last_used, last_ip, revoked"


def _api_token(f: sqlite3.Row) -> ApiToken:
    return ApiToken(*(f[k] for k in ApiToken.__dataclass_fields__))


class Auth:
    def __init__(self, store: Store, actor: str = "oaw"):
        self.db, self.actor = store, actor

    def _audit(self, action: str, name: str, detail: str = "") -> None:
        self.db.audit_admin(self.actor, action, f"user:{name}", detail)

    # --- users ---------------------------------------------------------------------

    def _validate_permissions(self, role: str, tenants: Iterable[str]) -> list[str]:
        if role not in ROLES:
            public = msg("role_not_valid")
            raise ConfigError(f"role not valid. Options: {', '.join(ROLES)}", public=public)
        if isinstance(tenants, str):
            raise ConfigError("tenants: a list was expected", public=msg("tenants_not_a_list"))
        entries = sorted(set(tenants))  # for an admin, who sees them all, these are the ones they serve
        existing = {f[0] for f in self.db.db.execute("SELECT id FROM tenants")}
        if missing_ones := [c for c in entries if c not in existing]:
            raise ConfigError(msg("tenants_missing", names=", ".join(missing_ones)))
        return entries

    def users(self) -> list[User]:
        return [_user(f) for f in self.db.db.execute("SELECT * FROM users ORDER BY name")]

    def user(self, name: str) -> User:
        f = self.db.db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        if f is None:
            raise NotFoundError(msg("user_missing", name=name))
        return _user(f)

    def add_user(
        self, name: str, password: str, role: str = "", tenants: Iterable[str] = (), *, profiles: Iterable[str] = ()
    ) -> User:
        """With ``profiles``, the role and the tenants are what they add up to and none can be given."""
        if not USERNAME.fullmatch(name) or name in RESERVED:
            raise ConfigError(msg("username_not_valid"))
        hashed = _hash(password)
        _strong(name, password)
        with self.db.transaction():
            chosen = list(dict.fromkeys(profiles))
            read_only: list[str] = []
            if chosen:
                if role or list(tenants):
                    raise ConfigError(msg("user_has_profile"))
                role, tenants, read_only = self._combined(name, chosen)
            entries = self._validate_permissions(role, tenants)
            if self.db.db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                raise OAWError(msg("user_exists", name=name))
            self.db.db.execute(
                "INSERT INTO users (name,password_hash,role,tenants,active,created,profiles,readonly) "
                "VALUES (?,?,?,?,1,?,?,?)",
                (name, hashed, role, json.dumps(entries), int(time.time()), json.dumps(chosen), json.dumps(read_only)),
            )
            given = f", profile={self._profile_names(chosen)}" if chosen else ""
            self._audit("add", name, f"role={role}, tenants={','.join(entries)}{given}")
        return self.user(name)

    def update_user(
        self,
        name: str,
        *,
        role: str | None = None,
        tenants: Iterable[str] | None = None,
        active: bool | None = None,
        profiles: Iterable[str] | None = None,
    ) -> User:
        """``profiles``: None leaves them as they are, a list of ids gives those and an empty one takes them away,
        keeping the role and tenants they had unless others are given. While they have any, neither can be changed
        here. Somebody who was analyst of some tenants and read-only on others cannot keep that without profiles:
        the role has to be said."""
        with self.db.transaction():
            u = self.user(name)
            chosen = list(u.profiles if profiles is None else dict.fromkeys(profiles))
            read_only: list[str] = []
            if chosen:
                if role is not None or tenants is not None:
                    raise ConfigError(msg("user_has_profile"))
                role, tenants, read_only = self._combined(name, chosen)
            elif u.read_only and role is None:
                raise ConfigError(msg("user_role_needed"))
            new_role = u.role if role is None else role
            entries = self._validate_permissions(new_role, u.tenants if tenants is None else tenants)
            new_active = u.active if active is None else bool(active)
            if u.role == "admin" and u.active and (new_role != "admin" or not new_active):
                self._another_admin_left(name)
            self.db.db.execute(
                "UPDATE users SET role=?, tenants=?, active=?, profiles=?, readonly=? WHERE name=?",
                (new_role, json.dumps(entries), int(new_active), json.dumps(chosen), json.dumps(read_only), name),
            )
            if not new_active:
                self.db.db.execute("DELETE FROM sessions WHERE user=?", (name,))
                self._revoke_tokens_of(name)  # for good: activating the user again does not bring them back
            action = "remove" if u.active and not new_active else "change"
            changes = [
                f"{k}={before} → {after}"
                for k, before, after in (
                    ("role", u.role, new_role),
                    ("tenants", ",".join(u.tenants) or "(nothing)", ",".join(entries) or "(nothing)"),
                    ("active", u.active, new_active),
                    ("profile", self._profile_names(u.profiles), self._profile_names(chosen)),
                    ("read_only", ",".join(u.read_only) or "(nothing)", ",".join(read_only) or "(nothing)"),
                )
                if before != after
            ]
            self._audit(action, name, ", ".join(changes) or "no changes")
        return self.user(name)

    # --- access profiles -------------------------------------------------------------

    def profiles(self) -> list[Profile]:
        return sorted(
            (_profile(f) for f in self.db.db.execute("SELECT * FROM profiles")), key=lambda p: p.name.casefold()
        )

    def profile(self, ident: str) -> Profile:
        f = self.db.db.execute("SELECT * FROM profiles WHERE id=?", (ident,)).fetchone()
        if f is None:
            raise NotFoundError(msg("profile_missing"))
        return _profile(f)

    def _profile_names(self, idents: Iterable[str]) -> str:
        return ",".join(sorted(self.profile(x).name for x in idents)) or "(nothing)"

    def profile_users(self, ident: str, *, all_of_them: bool = False) -> list[str]:
        """The active users who have it, or with ``all_of_them`` also the removed ones."""
        q = "SELECT name, profiles FROM users WHERE active=1 OR ? ORDER BY name"
        return [str(f["name"]) for f in self.db.db.execute(q, (all_of_them,)) if ident in json.loads(f["profiles"])]

    def _combined(self, user: str, idents: Iterable[str]) -> tuple[str, list[str], list[str]]:
        """Role, tenants and read-only tenants that the profiles add up to. One tenant with two roles is refused."""
        chosen = sorted((self.profile(x) for x in idents), key=lambda p: p.name.casefold())
        given: dict[str, Profile] = {}
        for p in chosen:
            for tenant in p.tenants:
                other = given.setdefault(tenant, p)
                if other.role != p.role:
                    found = self.db.db.execute("SELECT name FROM tenants WHERE id=?", (tenant,)).fetchone()
                    client = found["name"] if found else tenant
                    text = msg("profile_conflict", user=user, client=client, first=other.name, second=p.name)
                    raise OAWError(text)
        role = "analyst" if any(p.role == "analyst" for p in chosen) else "read-only"
        read_only = [t for t, p in given.items() if role == "analyst" and p.role == "read-only"]
        return role, sorted(given), sorted(read_only)

    def _validate_profile(self, ident: str, name: str, role: str, tenants: Iterable[str]) -> tuple[str, list[str]]:
        label = " ".join(name.split())
        if not label or len(label) > MAX_PROFILE_NAME or not label.isprintable():
            raise ConfigError(msg("profile_name", maximum=MAX_PROFILE_NAME))
        if any(p.name.casefold() == label.casefold() and p.id != ident for p in self.profiles()):
            raise OAWError(msg("profile_exists", name=label))
        if role not in PROFILE_ROLES:
            raise ConfigError(msg("profile_role", options=", ".join(PROFILE_ROLES)))
        return label, self._validate_permissions(role, tenants)

    def add_profile(self, name: str, role: str, tenants: Iterable[str]) -> Profile:
        ident = f"p{secrets.token_hex(4)}"
        with self.db.transaction():
            label, entries = self._validate_profile(ident, name, role, tenants)
            self.db.db.execute(
                "INSERT INTO profiles VALUES (?,?,?,?,?)",
                (ident, label, role, json.dumps(entries), int(time.time())),
            )
            detail = f"name={label}, role={role}, tenants={','.join(entries)}"
            self.db.audit_admin(self.actor, "add", f"profile:{ident}", detail)
        return self.profile(ident)

    def update_profile(
        self, ident: str, *, name: str | None = None, role: str | None = None, tenants: Iterable[str] | None = None
    ) -> Profile:
        """What changes reaches every user who has it, in the same transaction and from their next request."""
        with self.db.transaction():
            old = self.profile(ident)
            new_role = old.role if role is None else role
            label, entries = self._validate_profile(
                ident, old.name if name is None else name, new_role, old.tenants if tenants is None else tenants
            )
            self.db.db.execute(
                "UPDATE profiles SET name=?, role=?, tenants=? WHERE id=?",
                (label, new_role, json.dumps(entries), ident),
            )
            for user in self.profile_users(ident, all_of_them=True):
                who = self.user(user)
                role_now, tenants_now, read_only = self._combined(user, who.profiles)  # a conflict undoes it all
                self.db.db.execute(
                    "UPDATE users SET role=?, tenants=?, readonly=? WHERE name=?",
                    (role_now, json.dumps(tenants_now), json.dumps(read_only), user),
                )
            changes = [
                f"{k}={before} → {after}"
                for k, before, after in (
                    ("name", old.name, label),
                    ("role", old.role, new_role),
                    ("tenants", ",".join(old.tenants) or "(nothing)", ",".join(entries) or "(nothing)"),
                )
                if before != after
            ]
            if users := self.profile_users(ident):
                changes.append(f"users={','.join(users)}")
            self.db.audit_admin(self.actor, "change", f"profile:{ident}", ", ".join(changes) or "no changes")
        return self.profile(ident)

    def remove_profile(self, ident: str) -> None:
        """Only when no active user has it: whoever removes it has to say first what each of them gets."""
        with self.db.transaction():
            old = self.profile(ident)
            if users := self.profile_users(ident):
                raise OAWError(msg("profile_in_use", users=", ".join(users)))
            for user in self.profile_users(ident, all_of_them=True):  # only removed users are left
                who = self.user(user)
                rest = [x for x in who.profiles if x != ident]
                role, tenants, read_only = who.role, list(who.tenants), list[str]()
                if rest:
                    role, tenants, read_only = self._combined(user, rest)
                elif who.read_only:
                    role = "read-only"  # without profiles there is a single role: the narrower one
                self.db.db.execute(
                    "UPDATE users SET role=?, tenants=?, profiles=?, readonly=? WHERE name=?",
                    (role, json.dumps(tenants), json.dumps(rest), json.dumps(read_only), user),
                )
            self.db.db.execute("DELETE FROM profiles WHERE id=?", (ident,))
            self.db.audit_admin(self.actor, "remove", f"profile:{ident}", f"name={old.name}")

    def _another_admin_left(self, name: str) -> None:
        q = "SELECT 1 FROM users WHERE role='admin' AND active=1 AND name<>? LIMIT 1"
        if not self.db.db.execute(q, (name,)).fetchone():
            raise OAWError(msg("last_admin"))

    def change_password(self, name: str, password: str) -> None:
        """Closes the open sessions and revokes the API tokens: whoever had the old password may have made one."""
        hashed = _hash(password)
        _strong(name, password)
        with self.db.transaction():
            self.user(name)
            self.db.db.execute("UPDATE users SET password_hash=? WHERE name=?", (hashed, name))
            self.db.db.execute("DELETE FROM sessions WHERE user=?", (name,))
            self._audit("password_change", name)
            self._revoke_tokens_of(name)

    def change_own_password(self, name: str, current: str, new_value: str, token: str, now: int | None = None) -> None:
        """Requires the current password and keeps only the session it is asked from. The API tokens of the user are
        revoked like the other sessions: a token made by whoever knew the old password would outlive the change."""
        saved = self.verify(name, current)
        if saved is None:
            raise OAWError(msg("current_password_wrong"))
        if new_value == current:
            raise OAWError(msg("new_password_same"))
        hashed = _hash(new_value)
        _strong(name, new_value)
        with self.db.transaction():
            q = "UPDATE users SET password_hash=? WHERE name=? AND active=1 AND password_hash=?"
            if not self.db.db.execute(q, (hashed, name, saved)).rowcount:
                raise OAWError(msg("account_changed"))
            self.db.db.execute("DELETE FROM sessions WHERE user=? AND token_hash<>?", (name, _fingerprint(token)))
            self._audit("password_change", name)
            self._revoke_tokens_of(name)

    def disable(self, name: str) -> None:
        self.update_user(name, active=False)

    # --- sessions ------------------------------------------------------------------

    def verify(self, name: str, password: str) -> str | None:
        """The stored hash if the given password is right; without saying why not. Slowing down whoever
        guesses belongs to the caller: locking the account would let anyone shut a person out."""
        if len(password) > MAX_PASSWORD or not USERNAME.fullmatch(name):
            _matches("", _FILLER)
            return None
        f = self.db.db.execute("SELECT password_hash FROM users WHERE name=? AND active=1", (name,)).fetchone()
        saved = str(f["password_hash"]) if f else ""
        return saved if _matches(password, saved or _FILLER) and saved else None

    def log_in(self, name: str, password: str, now: int | None = None, code: str = "") -> str | None:
        """Returns the token of a new session, or None without saying why. With a second factor on, a right
        password without a code raises ``SecondFactorNeeded``, with a wrong one ``SecondFactorWrong`` and, after
        too many wrong ones, ``SecondFactorDelayed``. The code and the session go in one transaction: a code
        is not spent on a session that does not come to exist."""
        t = int(time.time()) if now is None else now
        saved = self.verify(name, password)
        if saved is None:
            return None
        # a password hashed with less than the current cost is hashed again now that it is known
        new_value = _hash(password) if saved.split("$")[1:4] != [str(_N), str(_R), str(_P)] else saved
        token = secrets.token_urlsafe(32)
        with self.db.transaction():
            # if meanwhile they were removed or the password changed, they do not get in
            q = "UPDATE users SET password_hash=? WHERE name=? AND active=1 AND password_hash=?"
            if not self.db.db.execute(q, (new_value, name, saved)).rowcount:
                return None
            state, until = self._factor(name, code, t)
            if state in _PASSED:
                self.drop_expired_sessions(t)
                self.db.db.execute(
                    "INSERT INTO sessions VALUES (?,?,?,?,?)", (_fingerprint(token), name, t, t + SESSION_TTL, t)
                )
        _refuse(state, until)  # outside: the count of wrong codes has to stay written
        return token

    def session(self, token: str, now: int | None = None, *, idle_limit: int = 0, activity: bool = True) -> User | None:
        """``idle_limit``, in minutes, closes a session nobody uses. What the page requests by itself, with
        ``activity`` false, does not keep it open."""
        t = int(time.time()) if now is None else now
        q = (
            "SELECT u.*, max(s.last_seen, s.created) AS used FROM sessions s JOIN users u ON u.name=s.user "
            "WHERE s.token_hash=? AND s.expires>? AND u.active=1"
        )
        f = self.db.db.execute(q, (_fingerprint(token), t)).fetchone()
        if f is None:
            return None
        if idle_limit and t - f["used"] >= idle_limit * 60:
            self.log_out(token)
            return None
        if activity and t - f["used"] >= 30:  # without writing to the database on every request
            self.db.db.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (t, _fingerprint(token)))
        return _user(f)

    # --- API tokens: each user creates them for themselves ---------------------------

    def create_token(
        self,
        user: str,
        name: str,
        scope: str = "read",
        days: int = TOKEN_DAYS,
        now: int | None = None,
        *,
        code: str | None = None,
    ) -> tuple[ApiToken, str]:
        """A new token of ``user`` and the token itself, which is returned this once and cannot be read again.

        With ``code``, which is how the console does it, whoever has the second factor on has to give a current
        code or a recovery code, checked and counted as at the login: the password and a stolen cookie are not
        enough to leave a token behind."""
        t = int(time.time()) if now is None else now
        label = name.strip() if isinstance(name, str) else ""
        if not label or len(label) > MAX_TOKEN_NAME or not label.isprintable():
            raise ConfigError(msg("token_name", maximum=MAX_TOKEN_NAME))
        if scope not in TOKEN_SCOPES:
            raise ConfigError(msg("token_scope", options=", ".join(TOKEN_SCOPES)))
        if type(days) is not int or not 1 <= days <= MAX_TOKEN_DAYS:
            raise ConfigError(msg("token_days", maximum=MAX_TOKEN_DAYS))
        ident = secrets.token_hex(6)
        # the id travels inside so that whoever holds a token can tell which one of the list it is
        secret = f"{TOKEN_PREFIX}{ident}_{secrets.token_urlsafe(32)}"
        with self.db.transaction():
            if not self.user(user).active:
                raise NotFoundError(msg("user_missing", name=user))
            q = "SELECT count(*) FROM api_tokens WHERE user=? AND revoked IS NULL AND expires>?"
            if self.db.db.execute(q, (user, t)).fetchone()[0] >= MAX_TOKENS:
                raise OAWError(msg("token_too_many", maximum=MAX_TOKENS))
            state, until = ("ok", 0) if code is None else self._factor(user, code, t)
            if state in _PASSED:
                self.db.db.execute(
                    "INSERT INTO api_tokens (id, token_hash, user, name, scope, created, expires) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (ident, _fingerprint(secret), user, label, scope, t, t + days * 86_400),
                )
                detail = {"user": user, "name": label, "scope": scope, "days": days}
                self.db.audit_admin(self.actor, "token_add", f"token:{ident}", detail)
                if scope == "decide":  # a new way to act on alerts without a person: the SOC hears about it
                    self.db.add_notice("", item(msg("notice_token_decide", user=user, name=label, id=ident)))
        _refuse(state, until)  # outside: the count of wrong codes has to stay written
        return self.token(ident), secret

    def token(self, ident: str) -> ApiToken:
        f = self.db.db.execute(f"SELECT {_TOKEN_COLUMNS} FROM api_tokens WHERE id=?", (ident,)).fetchone()  # noqa: S608
        if f is None:
            raise NotFoundError(msg("token_missing"))
        return _api_token(f)

    def tokens(self, user: str | None = None) -> list[ApiToken]:
        """The newest first. Of everyone without ``user``."""
        q = f"SELECT {_TOKEN_COLUMNS} FROM api_tokens WHERE (?1 IS NULL OR user=?1) ORDER BY created DESC, id"  # noqa: S608
        return [_api_token(f) for f in self.db.db.execute(q, (user,))]

    def revoke_token(self, ident: str, owner: str | None = None, now: int | None = None) -> ApiToken:
        """With ``owner``, only if it is theirs: somebody else's does not exist. Revoking twice changes nothing."""
        t = int(time.time()) if now is None else now
        with self.db.transaction():
            k = self.token(ident)
            if owner is not None and k.user != owner:
                raise NotFoundError(msg("token_missing"))
            if k.revoked is None:
                self.db.db.execute("UPDATE api_tokens SET revoked=? WHERE id=?", (t, ident))
                self.db.audit_admin(self.actor, "token_revoke", f"token:{ident}", {"user": k.user, "name": k.name})
        return self.token(ident)

    def _revoke_tokens_of(self, user: str) -> None:
        """Inside the transaction of what causes it."""
        q = "SELECT id FROM api_tokens WHERE user=? AND revoked IS NULL AND expires>? ORDER BY id"
        for f in self.db.db.execute(q, (user, int(time.time()))).fetchall():
            self.revoke_token(f["id"])

    def token_user(self, secret: str, ip: str = "", now: int | None = None) -> User | None:
        """The owner as they are right now, marked with the token and its scope; None without saying why. Role, tenants
        and whether they are still active are read on every request: nothing of that is copied into the token."""
        t = int(time.time()) if now is None else now
        if not secret.startswith(TOKEN_PREFIX) or len(secret) > 200:
            return None
        q = (
            "SELECT u.*, k.id AS token_id, k.scope, coalesce(k.last_used, 0) AS used, k.last_ip FROM api_tokens k "
            "JOIN users u ON u.name=k.user WHERE k.token_hash=? AND k.revoked IS NULL AND k.expires>? AND u.active=1"
        )
        f = self.db.db.execute(q, (_fingerprint(secret), t)).fetchone()
        if f is None:
            return None
        if t - f["used"] >= 30 or f["last_ip"] != ip:  # without writing to the database on every request
            self.db.db.execute("UPDATE api_tokens SET last_used=?, last_ip=? WHERE id=?", (t, ip[:64], f["token_id"]))
        return replace(_user(f), token=f["token_id"], scope=f["scope"])

    # --- second factor: optional, each user turns it on for themselves ----------------

    def has_totp(self, name: str) -> bool:
        f = self.db.db.execute("SELECT totp_secret FROM users WHERE name=?", (name,)).fetchone()
        return bool(f and f["totp_secret"])

    def _notice(self, code: str, name: str) -> None:
        """What lowers the guard of an account, or says its password is known, goes to the global channels."""
        self.db.add_notice("", item(msg(code, user=name)))

    def totp_begin(self, name: str, now: int | None = None) -> dict[str, str]:
        """A new secret that is not in use until ``totp_confirm`` gets a code made with it, within
        ``PENDING_TTL``. Starting again replaces the one before."""
        t = int(time.time()) if now is None else now
        secret = totp.new_secret()
        with self.db.transaction():
            self.user(name)
            if self.has_totp(name):
                raise OAWError(msg("totp_already_on"))
            self.db.db.execute("UPDATE users SET totp_pending=? WHERE name=?", (f"{t}:{secret}", name))
            self._audit("second_factor_begin", name)
        return {"secret": secret, "uri": totp.provisioning_uri(secret, name)}

    def totp_confirm(self, name: str, code: str, token: str = "", now: int | None = None) -> list[str]:
        """Turns the second factor on and returns the recovery codes, which are not shown again. Closes every
        other session of the user (all of them without ``token``): whoever turns it on because the password
        may be known must not leave the other one inside.

        The code that confirms is spent like any other, so the first login has to wait for the next one of
        the app: accepting it twice would be the replay the counter exists to refuse."""
        t = int(time.time()) if now is None else now
        with self.db.transaction():
            f = self.db.db.execute("SELECT totp_secret, totp_pending FROM users WHERE name=?", (name,)).fetchone()
            if f is None or f["totp_secret"] or not f["totp_pending"]:
                raise OAWError(msg("totp_already_on" if f and f["totp_secret"] else "totp_not_started"))
            started, _, secret = str(f["totp_pending"]).partition(":")
            if not secret or not started.isdigit() or not 0 <= t - int(started) <= PENDING_TTL:
                raise OAWError(msg("totp_setup_expired"))
            used = totp.verify(secret, code, t)
            if used is None:
                raise OAWError(msg("totp_code_wrong"))
            codes = totp.new_recovery_codes()
            q = (
                "UPDATE users SET totp_secret=?, totp_pending=NULL, totp_last=?, failures=0, locked_until=0, "
                "last_failure=0 WHERE name=?"
            )
            self.db.db.execute(q, (secret, used, name))
            self.db.db.execute("DELETE FROM recovery_codes WHERE user=?", (name,))
            self.db.db.executemany("INSERT INTO recovery_codes VALUES (?,?)", [(name, _fingerprint(c)) for c in codes])
            self.db.db.execute("DELETE FROM sessions WHERE user=? AND token_hash<>?", (name, _fingerprint(token)))
            # tokens get in without the code: one minted before by whoever had the password must not outlive this
            self._revoke_tokens_of(name)
            self._audit("second_factor_on", name)
        return codes

    def totp_disable(
        self, name: str, token: str = "", *, code: str | None = None, now: int | None = None, detail: str = ""
    ) -> None:
        """Turns it off and closes every other session of the user (all of them without ``token``).

        With ``code``, which is how a user does it, a current code or a recovery code is checked first when the
        factor is on: the password and a stolen cookie are not enough to take it away. Without it, it is the
        reset an administrator does at the command line for whoever lost the device."""
        t = int(time.time()) if now is None else now
        with self.db.transaction():
            self.user(name)
            was_on = self.has_totp(name)
            state, until = ("ok", 0) if code is None else self._factor(name, code, t)
            if state in _PASSED:
                q = (
                    "UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last=-1, failures=0, locked_until=0, "
                    "last_failure=0 WHERE name=?"
                )
                self.db.db.execute(q, (name,))
                self.db.db.execute("DELETE FROM recovery_codes WHERE user=?", (name,))
                if was_on:
                    self.db.db.execute(
                        "DELETE FROM sessions WHERE user=? AND token_hash<>?", (name, _fingerprint(token))
                    )
                    self._audit("second_factor_off", name, detail)
                    self._notice("notice_second_factor_reset" if code is None else "notice_second_factor_off", name)
        _refuse(state, until)

    def _factor(self, name: str, code: str, t: int) -> tuple[str, int]:
        """Checks the second factor inside the transaction of whoever calls. The state is ``off`` (the user has
        none), ``missing`` (no code given), ``ok`` (a code of the app, accepted once), ``recovery`` (a recovery
        code, now spent), ``wrong`` or ``wait``, the last one with the time until which codes are not looked at.

        Wrong codes are counted per account, in ``users.failures``, because a throttle per address does not stop
        someone with many addresses from trying the million codes. After ``CODE_FREE`` of them each further one
        has to wait twice as long, up to ``CODE_WAIT_MAX``, and the count is forgotten after a right code or
        ``CODE_MEMORY`` without failures: about a hundred guesses a day against the account, from anywhere.

        The price is that the count can delay the real user, so it is kept as hard to abuse as it can be: only
        whoever already has the password reaches this point, so a stranger cannot delay anyone, and recovery
        codes are neither delayed nor counted (50 random bits are not guessed at the speed the address throttle
        allows), so the user whose password is known still gets in with one and changes the password."""
        q = "SELECT totp_secret, totp_last, failures, last_failure, locked_until FROM users WHERE name=?"
        f = self.db.db.execute(q, (name,)).fetchone()
        if f is None or not f["totp_secret"]:  # never a key made out of a NULL
            return "off", 0
        if not code:
            return "missing", 0
        if recovery := _recovery(code):
            q = "DELETE FROM recovery_codes WHERE user=? AND code_hash=?"
            if not self.db.db.execute(q, (name, _fingerprint(recovery))).rowcount:
                return "wrong", 0
            left = self.db.db.execute("SELECT count(*) FROM recovery_codes WHERE user=?", (name,)).fetchone()[0]
            self._audit("recovery_code_used", name, f"left={left}")
            self._notice("notice_recovery_code_used", name)
            return "recovery", 0
        count = int(f["failures"]) if 0 <= t - int(f["last_failure"]) < CODE_MEMORY else 0
        if count >= CODE_FREE and t < int(f["locked_until"]):
            return "wait", int(f["locked_until"])
        used = totp.verify(str(f["totp_secret"]), code, t, last_used=int(f["totp_last"])) if len(code) <= 40 else None
        if used is not None:
            q = "UPDATE users SET totp_last=?, failures=0, locked_until=0, last_failure=0 WHERE name=? AND totp_last<?"
            if self.db.db.execute(q, (used, name, used)).rowcount:
                return "ok", 0
        count += 1
        wait = min(CODE_WAIT_MAX, 2 ** (count - CODE_FREE + 1)) if count >= CODE_FREE else 0
        q = "UPDATE users SET failures=?, last_failure=?, locked_until=? WHERE name=?"
        self.db.db.execute(q, (count, t, t + wait, name))
        if count == CODE_FREE:
            self._notice("notice_second_factor_guessing", name)
        return "wrong", 0

    def code_delays(self, now: int | None = None) -> dict[str, int]:
        """Users whose codes are not looked at now because of wrong ones, and until when."""
        t = int(time.time()) if now is None else now
        q = "SELECT name, locked_until FROM users WHERE failures>=? AND locked_until>? AND last_failure>?"
        return {f["name"]: int(f["locked_until"]) for f in self.db.db.execute(q, (CODE_FREE, t, t - CODE_MEMORY))}

    def forget_code_failures(self, name: str) -> None:
        self.db.db.execute("UPDATE users SET failures=0, locked_until=0, last_failure=0 WHERE name=?", (name,))

    def log_out(self, token: str) -> None:
        self.db.db.execute("DELETE FROM sessions WHERE token_hash=?", (_fingerprint(token),))

    def drop_expired_sessions(self, now: int | None = None) -> None:
        """Deletes expired sessions."""
        t = int(time.time()) if now is None else now
        self.db.db.execute("DELETE FROM sessions WHERE expires<=?", (t,))
