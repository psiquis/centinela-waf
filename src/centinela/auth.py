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

from centinela.errors import CentinelaError, ConfigError, NotFoundError
from centinela.locks import Locks
from centinela.messages import msg
from centinela.store import Store

ROLES = ("admin", "analyst", "read-only")
ACTIONS = ("view", "decide", "administer")
USERNAME = re.compile(r"[a-z0-9][a-z0-9._@-]{0,63}")
RESERVED = {"centinela", "console"}  # they sign in the audit log what no user does
MIN_PASSWORD, MAX_PASSWORD = 12, 1_024
MAX_FAILURES, LOCKOUT = 5, 15 * 60
SESSION_TTL = 12 * 3_600
_N, _R, _P = 2**17, 8, 1
# each computation asks for 128 MB: without a cap, many attempts at once exhaust the memory
_HASHING = threading.BoundedSemaphore(2)
# attempts on an account go one at a time: that way they do not go past the limit, and good ones only queue
_ACCOUNTS = Locks()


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


def _scrypt(password: str, shift_list: bytes, n: int, r: int, p: int) -> bytes:
    # surrogatepass: odd text arriving through JSON is a wrong password, not a program failure
    with _HASHING:
        data = password.encode("utf-8", "surrogatepass")
        return hashlib.scrypt(data, salt=shift_list, n=n, r=r, p=p, maxmem=256 * 1024 * 1024)


def _hash(password: str) -> str:
    if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
        raise ConfigError(msg("password_length", minimum=MIN_PASSWORD, maximum=MAX_PASSWORD))
    shift_list = secrets.token_bytes(16)
    return f"scrypt${_N}${_R}${_P}${shift_list.hex()}${_scrypt(password, shift_list, _N, _R, _P).hex()}"


def _matches(password: str, saved: str) -> bool:
    _, n, r, p, shift_list, expected = saved.split("$")
    return hmac.compare_digest(
        _scrypt(password, bytes.fromhex(shift_list), int(n), int(r), int(p)), bytes.fromhex(expected)
    )


# computed against this when there is no user, so that answering costs the same
_FILLER = f"scrypt${_N}${_R}${_P}${'00' * 16}${'00' * 64}"


def _fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def _user(f: sqlite3.Row) -> User:
    return User(f["name"], f["role"], tuple(json.loads(f["tenants"])), bool(f["active"]))


class Auth:
    def __init__(self, store: Store, actor: str = "centinela"):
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
            raise ConfigError(f"tenant {', '.join(missing_ones)} does not exist")
        return entries

    def users(self) -> list[User]:
        return [_user(f) for f in self.db.db.execute("SELECT * FROM users ORDER BY name")]

    def user(self, name: str) -> User:
        f = self.db.db.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        if f is None:
            raise NotFoundError(f"user {name} does not exist")
        return _user(f)

    def add_user(self, name: str, password: str, role: str, tenants: Iterable[str] = ()) -> User:
        if not USERNAME.fullmatch(name) or name in RESERVED:
            raise ConfigError(msg("username_not_valid"))
        hashed = _hash(password)
        with self.db.transaction():
            entries = self._validate_permissions(role, tenants)
            if self.db.db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                raise CentinelaError(msg("user_exists", name=name))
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
            raise CentinelaError(msg("last_admin"))

    def blocked(self, now: int | None = None) -> dict[str, int]:
        """Users locked out because of failures, and until when."""
        t = int(time.time()) if now is None else now
        q = "SELECT name, locked_until FROM users WHERE locked_until>?"
        return {f[0]: f[1] for f in self.db.db.execute(q, (t,))}

    def unblock(self, name: str) -> None:
        with self.db.transaction():
            self.user(name)
            self.db.db.execute("UPDATE users SET failures=0, locked_until=0 WHERE name=?", (name,))
            self._audit("unlock", name)

    def change_password(self, name: str, password: str) -> None:
        """Closes the open sessions and lifts the lock."""
        hashed = _hash(password)
        with self.db.transaction():
            self.user(name)
            self.db.db.execute(
                "UPDATE users SET password_hash=?, failures=0, locked_until=0 WHERE name=?", (hashed, name)
            )
            self.db.db.execute("DELETE FROM sessions WHERE user=?", (name,))
            self._audit("password_change", name)

    def change_own_password(self, name: str, current: str, new_value: str, token: str, now: int | None = None) -> None:
        """Requires the current password, which counts towards the lock, and keeps only the session it is asked from."""
        t = int(time.time()) if now is None else now
        saved = self._verify(name, current, t)
        if saved is None:
            raise CentinelaError(msg("current_password_wrong"))
        if new_value == current:
            raise CentinelaError(msg("new_password_same"))
        hashed = _hash(new_value)
        with self.db.transaction():
            q = "UPDATE users SET password_hash=?, failures=0, locked_until=0 WHERE name=? AND active=1 AND password_hash=?"
            if not self.db.db.execute(q, (hashed, name, saved)).rowcount:
                raise CentinelaError(msg("account_changed"))
            self.db.db.execute("DELETE FROM sessions WHERE user=? AND token_hash<>?", (name, _fingerprint(token)))
            self._audit("password_change", name)

    def disable(self, name: str) -> None:
        self.update_user(name, active=False)

    # --- sessions ------------------------------------------------------------------

    def _verify(self, name: str, password: str, now: int) -> str | None:
        """The stored hash if the given password is right. Counts failures and locks; without saying why not."""
        if len(password) > MAX_PASSWORD or not USERNAME.fullmatch(name):
            _matches("", _FILLER)
            return None
        with _ACCOUNTS.holding(name):
            q = "SELECT password_hash, locked_until FROM users WHERE name=? AND active=1"
            f = self.db.db.execute(q, (name,)).fetchone()
            free = f is not None and f["locked_until"] <= now
            saved = str(f["password_hash"]) if free else ""
            if _matches(password, saved or _FILLER) and saved:
                self.db.db.execute("UPDATE users SET failures=0, locked_until=0 WHERE name=?", (name,))
                return saved
            if free:
                self._record_failure(name, now)
            return None

    def _record_failure(self, name: str, now: int) -> None:
        """Isolated failures expire: only those that pile up in a short time lock."""
        with self.db.transaction():
            f = self.db.db.execute("SELECT failures, last_failure FROM users WHERE name=?", (name,)).fetchone()
            failures, until = (f["failures"] if now - f["last_failure"] < LOCKOUT else 0) + 1, 0
            if failures >= MAX_FAILURES:
                failures, until = 0, now + LOCKOUT
            q = "UPDATE users SET failures=?, locked_until=?, last_failure=? WHERE name=?"
            self.db.db.execute(q, (failures, until, now, name))

    def log_in(self, name: str, password: str, now: int | None = None) -> str | None:
        """Returns the token of a new session, or None without saying why."""
        t = int(time.time()) if now is None else now
        saved = self._verify(name, password, t)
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
            self.sanitize(t)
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

    def log_out(self, token: str) -> None:
        self.db.db.execute("DELETE FROM sessions WHERE token_hash=?", (_fingerprint(token),))

    def sanitize(self, now: int | None = None) -> None:
        """Deletes expired sessions."""
        t = int(time.time()) if now is None else now
        self.db.db.execute("DELETE FROM sessions WHERE expires<=?", (t,))
