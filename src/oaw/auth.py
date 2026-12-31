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
from dataclasses import dataclass

from oaw import totp
from oaw.errors import ConfigError, NotFoundError, OAWError
from oaw.messages import msg
from oaw.store import Store

ROLES = ("admin", "analyst", "read-only")
ACTIONS = ("view", "decide", "administer")
USERNAME = re.compile(r"[a-z0-9][a-z0-9._@-]{0,63}")
RESERVED = {"oaw", "console"}  # they sign in the audit log what no user does
MIN_PASSWORD, MAX_PASSWORD = 12, 1_024
SESSION_TTL = 12 * 3_600
_N, _R, _P = 2**17, 8, 1
# each computation asks for 128 MB: without a cap, many attempts at once exhaust the memory
_HASHING = threading.BoundedSemaphore(2)


@dataclass(frozen=True)
class User:
    name: str
    role: str
    tenants: tuple[str, ...] = ()
    active: bool = True

    def can(self, action: str, tenant: str | None = None) -> bool:
        """The only place where it is decided what each one can do."""
        if action not in ACTIONS:
            raise ValueError(f"unknown action: {action}")
        if not self.active:
            return False
        if self.role == "admin":
            return True
        if action == "administer" or tenant not in self.tenants:
            return False
        return action == "view" or self.role == "analyst"

    def serves(self, tenant: str) -> bool:
        """Whether they are among those who handle that tenant. An administrator sees everything, but that does not mean they serve it."""
        return self.active and self.role != "read-only" and tenant in self.tenants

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


def _user(f: sqlite3.Row) -> User:
    return User(f["name"], f["role"], tuple(json.loads(f["tenants"])), bool(f["active"]))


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

    def add_user(self, name: str, password: str, role: str, tenants: Iterable[str] = ()) -> User:
        if not USERNAME.fullmatch(name) or name in RESERVED:
            raise ConfigError(msg("username_not_valid"))
        hashed = _hash(password)
        _strong(name, password)
        with self.db.transaction():
            entries = self._validate_permissions(role, tenants)
            if self.db.db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                raise OAWError(msg("user_exists", name=name))
            self.db.db.execute(
                "INSERT INTO users (name,password_hash,role,tenants,active,created) VALUES (?,?,?,?,1,?)",
                (name, hashed, role, json.dumps(entries), int(time.time())),
            )
            self._audit("add", name, f"role={role}, tenants={','.join(entries)}")
        return self.user(name)

    def update_user(
        self, name: str, *, role: str | None = None, tenants: Iterable[str] | None = None, active: bool | None = None
    ) -> User:
        with self.db.transaction():
            u = self.user(name)
            new_role = u.role if role is None else role
            entries = self._validate_permissions(new_role, u.tenants if tenants is None else tenants)
            new_active = u.active if active is None else bool(active)
            if u.role == "admin" and u.active and (new_role != "admin" or not new_active):
                self._another_admin_left(name)
            self.db.db.execute(
                "UPDATE users SET role=?, tenants=?, active=? WHERE name=?",
                (new_role, json.dumps(entries), int(new_active), name),
            )
            if not new_active:
                self.db.db.execute("DELETE FROM sessions WHERE user=?", (name,))
            action = "remove" if u.active and not new_active else "change"
            changes = [
                f"{k}={before} → {after}"
                for k, before, after in (
                    ("role", u.role, new_role),
                    ("tenants", ",".join(u.tenants) or "(nothing)", ",".join(entries) or "(nothing)"),
                    ("active", u.active, new_active),
                )
                if before != after
            ]
            self._audit(action, name, ", ".join(changes) or "no changes")
        return self.user(name)

    def _another_admin_left(self, name: str) -> None:
        q = "SELECT 1 FROM users WHERE role='admin' AND active=1 AND name<>? LIMIT 1"
        if not self.db.db.execute(q, (name,)).fetchone():
            raise OAWError(msg("last_admin"))

    def change_password(self, name: str, password: str) -> None:
        """Closes the open sessions."""
        hashed = _hash(password)
        _strong(name, password)
        with self.db.transaction():
            self.user(name)
            self.db.db.execute("UPDATE users SET password_hash=? WHERE name=?", (hashed, name))
            self.db.db.execute("DELETE FROM sessions WHERE user=?", (name,))
            self._audit("password_change", name)

    def change_own_password(self, name: str, current: str, new_value: str, token: str, now: int | None = None) -> None:
        """Requires the current password and keeps only the session it is asked from."""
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
        password without a code raises ``SecondFactorNeeded``; a wrong code is one more failed attempt."""
        t = int(time.time()) if now is None else now
        saved = self.verify(name, password)
        if saved is None:
            return None
        if self.has_totp(name):
            if not code:
                raise SecondFactorNeeded
            if not self._second_factor(name, code, t):
                return None
        # a password hashed with less than the current cost is hashed again now that it is known
        new_value = _hash(password) if saved.split("$")[1:4] != [str(_N), str(_R), str(_P)] else saved
        token = secrets.token_urlsafe(32)
        with self.db.transaction():
            # if meanwhile they were removed or the password changed, they do not get in
            q = "UPDATE users SET password_hash=? WHERE name=? AND active=1 AND password_hash=?"
            if not self.db.db.execute(q, (new_value, name, saved)).rowcount:
                return None
            self.drop_expired_sessions(t)
            self.db.db.execute(
                "INSERT INTO sessions VALUES (?,?,?,?,?)", (_fingerprint(token), name, t, t + SESSION_TTL, t)
            )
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

    # --- second factor: optional, each user turns it on for themselves ----------------

    def has_totp(self, name: str) -> bool:
        f = self.db.db.execute("SELECT totp_secret FROM users WHERE name=?", (name,)).fetchone()
        return bool(f and f["totp_secret"])

    def totp_begin(self, name: str) -> dict[str, str]:
        """A new secret that is not in use until ``totp_confirm`` gets a code made with it."""
        if self.has_totp(name):
            raise OAWError(msg("totp_already_on"))
        secret = totp.new_secret()
        self.db.db.execute("UPDATE users SET totp_pending=? WHERE name=?", (secret, self.user(name).name))
        return {"secret": secret, "uri": totp.provisioning_uri(secret, name)}

    def totp_confirm(self, name: str, code: str, now: int | None = None) -> list[str]:
        """Turns the second factor on and returns the recovery codes, which are not shown again."""
        t = int(time.time()) if now is None else now
        with self.db.transaction():
            f = self.db.db.execute("SELECT totp_secret, totp_pending FROM users WHERE name=?", (name,)).fetchone()
            if f is None or f["totp_secret"] or not f["totp_pending"]:
                raise OAWError(msg("totp_already_on" if f and f["totp_secret"] else "totp_not_started"))
            used = totp.verify(str(f["totp_pending"]), code, t)
            if used is None:
                raise OAWError(msg("totp_code_wrong"))
            codes = totp.new_recovery_codes()
            q = "UPDATE users SET totp_secret=totp_pending, totp_pending=NULL, totp_last=? WHERE name=?"
            self.db.db.execute(q, (used, name))
            self.db.db.execute("DELETE FROM recovery_codes WHERE user=?", (name,))
            self.db.db.executemany("INSERT INTO recovery_codes VALUES (?,?)", [(name, _fingerprint(c)) for c in codes])
            self._audit("second_factor_on", name)
        return codes

    def totp_disable(self, name: str) -> None:
        with self.db.transaction():
            q = "UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last=-1 WHERE name=?"
            self.db.db.execute(q, (self.user(name).name,))
            self.db.db.execute("DELETE FROM recovery_codes WHERE user=?", (name,))
            self._audit("second_factor_off", name)

    def _second_factor(self, name: str, code: str, t: int) -> bool:
        """A code of the app, which is accepted once, or a recovery code, which is spent."""
        if len(code) > 40:
            return False
        with self.db.transaction():
            f = self.db.db.execute("SELECT totp_secret, totp_last FROM users WHERE name=?", (name,)).fetchone()
            used = totp.verify(str(f["totp_secret"]), code, t, last_used=int(f["totp_last"]))
            if used is not None:
                q = "UPDATE users SET totp_last=? WHERE name=? AND totp_last<?"
                return bool(self.db.db.execute(q, (used, name, used)).rowcount)
            q = "DELETE FROM recovery_codes WHERE user=? AND code_hash=?"
            spent = bool(self.db.db.execute(q, (name, _fingerprint(code.strip().lower()))).rowcount)
            if spent:
                self._audit("recovery_code_used", name)
            return spent

    def log_out(self, token: str) -> None:
        self.db.db.execute("DELETE FROM sessions WHERE token_hash=?", (_fingerprint(token),))

    def drop_expired_sessions(self, now: int | None = None) -> None:
        """Deletes expired sessions."""
        t = int(time.time()) if now is None else now
        self.db.db.execute("DELETE FROM sessions WHERE expires<=?", (t,))
