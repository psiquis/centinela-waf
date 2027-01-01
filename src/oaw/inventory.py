"""Tenants, connections and services of SOC mode, stored in the database.

Secrets do not go in here: each connection only stores the name of its variable, and the value
goes to ``secrets.env`` through ``write_secret``. Removals are logical.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import sqlite3
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from oaw.appliers import APPLIERS
from oaw.config import AGENT_ROLES, PERMISSIONS, SOURCE_KEYS, Config, Service, _keys, _service, validate_agent
from oaw.errors import ConfigError, NotFoundError, OAWError, public_message
from oaw.http import validate_url
from oaw.i18n import LANGUAGES
from oaw.llm import CONNECTION_KEYS, check_connection, connection_url
from oaw.messages import msg
from oaw.notifications import CHANNEL_SECRETS, CHANNEL_TYPES, check_channel
from oaw.sources import SOURCE_KINDS, create_source
from oaw.sources.capabilities import API_TYPES, CONNECTION_REQUIRED
from oaw.store import Store

log = logging.getLogger("oaw")

IDENT = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
VARIABLE_RE = re.compile(r"[A-Z_][A-Z0-9_]{0,99}")
LOCAL = "local"  # implicit tenant of local mode
# changing one of these changes what an approval was given for
_APPROVAL_KEYS = ("waf", "zone", "waf_options", "dual_approval", "allow_apply", "waf_connection", "connection")
# what can be put in each type of connection; the first three require a secret
KINDS: dict[str, set[str]] = {k: set(t.options) for k, t in SOURCE_KINDS.items()}
WITH_SECRET = tuple(k for k, t in SOURCE_KINDS.items() if t.with_secret)
# a service cannot change where the secret is sent or which file is read
CONNECTION_ONLY = {
    "type", "url", "secret_env", "user", "ca", "allow_http", "key_id", "key_type", "path",
    "login_url", "tenant_id", "client_id", "workspace_id", "region", "access_key_id",
}  # fmt: skip
# connection values of the vendor APIs that end up in an address or a signature
CONNECTION_VALUES = {
    "tenant_id": re.compile(r"[0-9a-fA-F-]{36}"),
    "client_id": re.compile(r"[0-9a-fA-F-]{36}"),
    "workspace_id": re.compile(r"[0-9a-fA-F-]{36}"),
    "region": re.compile(r"[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]"),
    "access_key_id": re.compile(r"[A-Z0-9]{16,128}"),
}
MODEL_PREFIX = "OAW_MODEL_"
CHANNELS = CHANNEL_TYPES
_REPEATED = msg("secret_name_taken")

MAX_EMAIL_CHANNELS = 5  # per client


def tenant_prefix(tenant: str) -> str:
    return f"OAW_SECRET_{tenant}_".upper().replace("-", "_")


def secret_name(tenant: str, connection: str) -> str:
    """Variable in which the secret of a connection is stored."""
    return tenant_prefix(tenant) + connection.upper().replace("-", "_")


def model_secret_name(connection: str) -> str:
    """The key of a model connection. It belongs to the server, not to a client: hence another prefix."""
    return MODEL_PREFIX + connection.upper().replace("-", "_")


def restore_secrets(path: Path, content: bytes | None) -> None:
    """Leaves the file as it was (None: it did not exist)."""
    if content is None:
        path.unlink(missing_ok=True)
        return
    if path.exists() and path.read_bytes() == content:
        return
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".secrets-")  # born with 600 permissions
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def write_secret(secrets_path: str | Path, name: str, value: str) -> None:
    """Sets or changes one variable without touching the other lines. Errors do not repeat the value."""
    path, value = Path(secrets_path), value.strip()
    if not VARIABLE_RE.fullmatch(name):
        raise ConfigError("variable name not valid", public=msg("secret_not_saved"))
    if not value or len(value.splitlines()) != 1 or "\0" in value:
        public = msg("secret_empty_or_multiline")
        raise ConfigError(f"{name}: the secret cannot be empty or contain line breaks", public=public)
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(path.with_name(path.name + ".lock"), os.O_CREAT | os.O_WRONLY, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        text = path.read_bytes().decode() if path.exists() else ""
        lines, deployed_rule = [], False
        for line in text.split("\n"):
            if not line.startswith("#") and "=" in line and line.split("=", 1)[0].strip() == name:
                if not deployed_rule:
                    lines.append(f"{name}={value}")
                    deployed_rule = True
            else:
                lines.append(line)
        if not deployed_rule:
            end = [""] if lines[-1] == "" else []
            lines = [*lines[: len(lines) - len(end)], f"{name}={value}", ""]
        fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".secrets-")  # born with 600 permissions
        try:
            with os.fdopen(fd, "wb") as f:
                f.write("\n".join(lines).encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, path)
        finally:
            Path(temp).unlink(missing_ok=True)


def remove_secrets(secrets_path: str | Path, unwanted: Callable[[str], bool]) -> list[str]:
    """Drops the lines of the variables ``unwanted`` accepts. Returns their names."""
    path = Path(secrets_path)
    if not path.exists():
        return []
    with os.fdopen(os.open(path.with_name(path.name + ".lock"), os.O_CREAT | os.O_WRONLY, 0o600), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        gone, lines = [], []
        for line in path.read_bytes().decode().split("\n"):
            name = line.split("=", 1)[0].strip()
            if not line.startswith("#") and "=" in line and unwanted(name):
                gone.append(name)
            else:
                lines.append(line)
        if gone:
            restore_secrets(path, "\n".join(lines).encode())
    return gone


def _language(value: str) -> None:
    if value not in LANGUAGES:
        raise ConfigError(msg("language_not_valid", options=", ".join(LANGUAGES)))


def _ident(what: str, value: str) -> None:
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        raise ConfigError(msg("identifier_malformed", what=what))


def _text(where: str, v: Any, maximum: int, *, empty: bool = False) -> str:
    if not isinstance(v, str) or len(v.strip()) > maximum or not (empty or v.strip()):
        public = msg("text_required", field=where, maximum=maximum)
        raise ConfigError(f"{where}: a text of at most {maximum} characters was expected", public=public)
    return v.strip()


def _tenant(f: sqlite3.Row) -> dict[str, Any]:
    return {
        **dict(f),
        "active": bool(f["active"]),
        "use_llm": bool(f["use_llm"]),
        "notifications": json.loads(f["notifications"]),
    }


def _connection(f: sqlite3.Row) -> dict[str, Any]:
    return {**dict(f), "active": bool(f["active"]), "data": json.loads(f["data"])}


def _service_row(f: sqlite3.Row) -> dict[str, Any]:
    return {**dict(f), "active": bool(f["active"]), "config": json.loads(f["config"])}


def _destination(data: Mapping[str, Any]) -> str:
    """Only scheme and server: that is what matters in the audit log."""
    if not data.get("url"):
        return ""
    p = urlsplit(str(data["url"]))
    return f", destination={p.scheme}://{p.netloc}"


def _value(v: Any) -> str:
    """A value in an audit line. Without ", ", which separates one change from the next."""
    text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return text.replace(", ", "; ") if v not in (None, "") else "(nothing)"


def _changes(before: Mapping[str, Any], after: Mapping[str, Any]) -> list[str]:
    """One "field=before → after" entry for each field that changes."""
    out = []
    for k in sorted({*before, *after}):
        if before.get(k) != after.get(k):
            out.append(f"{k}={_value(before.get(k))} → {_value(after.get(k))}")
    return out


def _visible_ones(data: Mapping[str, Any]) -> dict[str, Any]:
    """The data of a connection as it is written down: from the address, only scheme and server."""
    out = dict(data)
    for key in ("url", "login_url"):
        if out.get(key):
            parts = urlsplit(str(out[key]))
            out[key] = f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}"
    if out.get("ca"):
        out["ca"] = os.path.basename(str(out["ca"]))
    return out


def _channels(notifications: Sequence[Mapping[str, Any]]) -> str:
    return ",".join(str(a.get("type")) for a in notifications)


def _only_from_server(config: Mapping[str, Any]) -> None:
    """What relaxes a safeguard is not something one console session can turn on."""
    for key, relaxed in PERMISSIONS.items():
        if config.get(key) is relaxed:
            raise ConfigError(msg("permission_server_only", key=key))


class Inventory:
    def __init__(self, store: Store, actor: str = "oaw", permissions: Mapping[str, Mapping[str, bool]] | None = None):
        self.db, self.actor, self.permissions = store, actor, dict(permissions or {})

    def _audit(self, action: str, obj: str, detail: str = "") -> None:
        self.db.audit_admin(self.actor, action, obj, detail)

    def _secrets_in_use(
        self, *, without_notifications_from: str = "", without_connection: tuple[str, str] = ("", "")
    ) -> set[str]:
        """Two different identifiers can give the same variable name: it is never shared."""
        used = set()
        for f in self.db.db.execute("SELECT tenant, id, secret_env FROM connections"):
            if (f["tenant"], f["id"]) != without_connection:
                used.add(f["secret_env"])
        for f in self.db.db.execute("SELECT notifications FROM tenants WHERE id<>?", (without_notifications_from,)):
            used |= {a[k] for a in json.loads(f["notifications"]) for k in CHANNEL_SECRETS if a.get(k)}
        used |= {f[0] for f in self.db.db.execute("SELECT secret_env FROM model_connections")}
        return used - {""}

    # --- tenants -------------------------------------------------------------------

    def _notification_config(self, tenant: str, notifications: Any) -> list[dict[str, Any]]:
        if not isinstance(notifications, Sequence) or isinstance(notifications, str):
            raise ConfigError("notifications: a list was expected", public=msg("channels_bad_format"))
        others_data = self._secrets_in_use(without_notifications_from=tenant)
        out: list[dict[str, Any]] = []
        mail_names: set[str] = set()
        for a in notifications:
            a = check_channel(a)
            if a["type"] == "email":  # two of one client are told apart by their name
                if a.get("name", "") in mail_names:
                    raise ConfigError(
                        "notifications: two email channels with the same name", public=msg("email_name_repeated")
                    )
                mail_names.add(a.get("name", ""))
                if len(mail_names) > MAX_EMAIL_CHANNELS:
                    public = msg("email_too_many", max=MAX_EMAIL_CHANNELS)
                    raise ConfigError(f"notifications: more than {MAX_EMAIL_CHANNELS} email channels", public=public)
            if "notice" in a.get("events", ()):  # what concerns the server goes to the channels of the server only
                raise ConfigError(
                    "notifications.events: notice is not for a client", public=msg("channel_events_not_valid")
                )
            if a["type"] not in ("console", "email") and not a.get("url_env"):
                public = msg("channel_needs_address", kind=a["type"])
                raise ConfigError(f"the {a['type']} notification needs url_env", public=public)
            for k in CHANNEL_SECRETS:
                v = a.get(k)
                if v and not (isinstance(v, str) and VARIABLE_RE.fullmatch(v) and v.startswith(tenant_prefix(tenant))):
                    text = f"notifications.{k}: the variable name must start with {tenant_prefix(tenant)}"
                    raise ConfigError(text, public=msg("channel_secret_not_saved"))
                if v in others_data:
                    raise ConfigError(f"notifications.{k}: variable {v} is already used elsewhere", public=_REPEATED)
            out.append(a)
        return out

    def tenants(self) -> list[dict[str, Any]]:
        return [_tenant(f) for f in self.db.db.execute("SELECT * FROM tenants ORDER BY id")]

    def tenant(self, cid: str) -> dict[str, Any]:
        f = self.db.db.execute("SELECT * FROM tenants WHERE id=?", (cid,)).fetchone()
        if f is None:
            raise NotFoundError(msg("tenant_missing", name=cid))
        return _tenant(f)

    def add_tenant(
        self,
        cid: str,
        name: str,
        *,
        contact: str = "",
        use_llm: bool = True,
        notifications: Sequence[Mapping[str, Any]] = (),
        language: str = "en",
    ) -> None:
        _ident("tenant", cid)
        _language(language)
        if cid == LOCAL:
            raise ConfigError(msg("tenant_reserved", name=LOCAL))
        name = _text("name", name, 100)
        contact = _text("contact", contact, 200, empty=True)
        with self.db.transaction():
            if self.db.db.execute("SELECT 1 FROM tenants WHERE id=?", (cid,)).fetchone():
                raise OAWError(msg("tenant_exists", name=cid))
            channels = json.dumps(self._notification_config(cid, notifications))
            self.db.db.execute(
                "INSERT INTO tenants (id,name,contact,active,use_llm,notifications,created,language) VALUES (?,?,?,1,?,?,?,?)",
                (cid, name, contact, int(bool(use_llm)), channels, int(time.time()), language),
            )
            detail = f"name={name}, use_llm={bool(use_llm)}, notifications={_channels(notifications)}"
            self._audit("add", f"tenant:{cid}", detail)

    def update_tenant(
        self,
        cid: str,
        *,
        name: str | None = None,
        contact: str | None = None,
        use_llm: bool | None = None,
        notifications: Sequence[Mapping[str, Any]] | None = None,
        active: bool | None = None,
        note: str = "",
        language: str | None = None,
    ) -> None:
        if language is not None:
            _language(language)
        with self.db.transaction():
            c = self.tenant(cid)
            self.db.db.execute(
                "UPDATE tenants SET name=?, contact=?, use_llm=?, notifications=?, active=?, language=? WHERE id=?",
                (
                    c["name"] if name is None else _text("name", name, 100),
                    c["contact"] if contact is None else _text("contact", contact, 200, empty=True),
                    int(c["use_llm"] if use_llm is None else bool(use_llm)),
                    json.dumps(
                        c["notifications"] if notifications is None else self._notification_config(cid, notifications)
                    ),
                    int(c["active"] if active is None else bool(active)),
                    c["language"] if language is None else language,
                    cid,
                ),
            )
            keys = ("name", "contact", "use_llm", "active", "language")
            now = self.tenant(cid)
            changes = _changes({k: c[k] for k in keys}, {k: now[k] for k in keys})
            if notifications is not None:
                changes.append(
                    f"notifications={_channels(c['notifications']) or '(nothing)'} → {_channels(notifications) or '(nothing)'}"
                )
            action = "remove" if active is False and c["active"] else "change"
            self._audit(action, f"tenant:{cid}", ", ".join([*changes, *([note] if note else [])]))

    def deactivate_tenant(self, cid: str) -> None:
        self.update_tenant(cid, active=False)

    # --- connections ---------------------------------------------------------------

    def _data(self, kind: str, data: Any) -> dict[str, Any]:
        if kind not in KINDS:
            public = msg("connection_type_choose")
            raise ConfigError(f"connection type not valid. Options: {', '.join(KINDS)}", public=public)
        d = dict(_keys(f"connection {kind}", data, KINDS[kind]))
        for key in CONNECTION_REQUIRED.get(kind, ()):
            if key != "url" and not (isinstance(d.get(key), str) and CONNECTION_VALUES[key].fullmatch(d[key])):
                public = msg("source_field_not_valid", field=key)
                raise ConfigError(f"the {kind} connection needs a valid {key}", public=public)
        if "login_url" in d:
            try:
                validate_url(str(d["login_url"]), bool(d.get("allow_http")))
            except ValueError as e:
                public = msg("connection_url_not_valid")
                raise ConfigError(f"the {kind} connection needs a valid login_url", public=public) from e
        if kind == "file":
            _text("path", d.get("path"), 500)
        elif not SOURCE_KINDS[kind].default_url or "url" in d:
            if not isinstance(d.get("url"), str):
                raise ConfigError(f"the {kind} connection needs url", public=msg("connection_url_required"))
            try:
                validate_url(d["url"], bool(d.get("allow_http")))
            except ValueError as e:
                public = msg("connection_url_not_valid")
                raise ConfigError(f"the {kind} connection needs a valid url", public=public) from e
        return d

    def _secret(self, tenant: str, cid: str, kind: str, with_secret: bool) -> str:
        if kind == "file" or (kind not in WITH_SECRET and not with_secret):
            return ""
        name = secret_name(tenant, cid)
        if name in self._secrets_in_use(without_connection=(tenant, cid)):
            text = f"variable {name} is already used elsewhere: choose another identifier"
            raise ConfigError(text, public=_REPEATED)
        return name

    def connections(self, tenant: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM connections WHERE tenant=? ORDER BY id"
        return [_connection(f) for f in self.db.db.execute(q, (tenant,))]

    def connection(self, tenant: str, cid: str) -> dict[str, Any]:
        q = "SELECT * FROM connections WHERE tenant=? AND id=?"
        f = self.db.db.execute(q, (tenant, cid)).fetchone()
        if f is None:
            raise NotFoundError(msg("connection_missing", name=cid, tenant=tenant))
        return _connection(f)

    def add_connection(
        self, tenant: str, cid: str, kind: str, data: Mapping[str, Any], *, with_secret: bool = True
    ) -> str:
        """Returns the name of the variable where the secret has to be stored, or "" if it has none."""
        _ident("connection", cid)
        d = self._data(kind, data)
        with self.db.transaction():
            self.tenant(tenant)
            if self.db.db.execute("SELECT 1 FROM connections WHERE tenant=? AND id=?", (tenant, cid)).fetchone():
                raise OAWError(msg("connection_exists", name=cid))
            secret = self._secret(tenant, cid, kind, with_secret)
            self.db.db.execute(
                "INSERT INTO connections (tenant,id,type,data,secret_env) VALUES (?,?,?,?,?)",
                (tenant, cid, kind, json.dumps(d, ensure_ascii=False), secret),
            )
            self._audit("add", f"connection:{tenant}/{cid}", f"type={kind}{_destination(d)}")
        return secret

    def update_connection(
        self,
        tenant: str,
        cid: str,
        data: Mapping[str, Any] | None = None,
        *,
        with_secret: bool | None = None,
        active: bool | None = None,
        note: str = "",
    ) -> str:
        """``data`` replaces the previous one. It does not leave the services using it broken.

        ``with_secret``: True if a new secret comes with the change, which is then stored under the name returned.
        Without it (None) the name stays as it is, because the value does: one from an earlier version has another.
        """
        with self.db.transaction():
            c = self.connection(tenant, cid)
            d = c["data"] if data is None else self._data(c["type"], data)
            secret = c["secret_env"] if with_secret is None else self._secret(tenant, cid, c["type"], with_secret)
            alive = c["active"] if active is None else bool(active)
            self.db.db.execute(
                "UPDATE connections SET data=?, secret_env=?, active=? WHERE tenant=? AND id=?",
                (json.dumps(d, ensure_ascii=False), secret, int(alive), tenant, cid),
            )
            for s in self.services(tenant):
                if s["active"] and cid in (s["config"].get("connection"), s["config"].get("waf_connection")):
                    self.build(tenant, s["id"], s["config"])
            changed_ones = sorted(k for k in {*d, *c["data"]} if d.get(k) != c["data"].get(k))
            detail = ", ".join([
                f"changed={','.join(changed_ones)}", *_changes(_visible_ones(c["data"]), _visible_ones(d)),
                *_changes({"active": c["active"]}, {"active": alive}), *([note] if note else []),
            ]) + _destination(d)  # fmt: skip
            self._audit("remove" if c["active"] and not alive else "change", f"connection:{tenant}/{cid}", detail)
        return secret

    def deactivate_connection(self, tenant: str, cid: str) -> None:
        """Fails if some active service uses it."""
        self.update_connection(tenant, cid, active=False)

    # --- services ------------------------------------------------------------------

    def _live(self, tenant: str, cid: Any) -> dict[str, Any]:
        c = self.connection(tenant, str(cid))
        if not c["active"]:
            raise ConfigError(msg("connection_removed", name=str(cid)))
        return c

    def zone_of_others(self, tenant: str, zone: str) -> bool:
        """Whether an active service of another active client already has that domain."""
        q = """SELECT s.config FROM services s JOIN tenants t ON t.id=s.tenant
               WHERE s.tenant<>? AND s.active=1 AND t.active=1"""
        return bool(zone) and any(
            (c := json.loads(f["config"])).get("waf") == "cloudflare" and c.get("zone") == zone
            for f in self.db.db.execute(q, (tenant,))
        )

    @staticmethod
    def _source_fits_waf(s: Service) -> None:
        """A vendor API reads its own WAF. Checked when the choice is made: services saved before keep working."""
        kind = str(s.source.get("type"))
        if kind in API_TYPES and s.waf not in API_TYPES[kind]:
            public = msg("log_source_wrong_waf", source=kind)
            raise ConfigError(f"{s.name}: {kind} cannot read the logs of {s.waf}", public=public)

    def build(self, tenant: str, sid: str, config: Mapping[str, Any]) -> Service:
        """The same validator as for the TOML, plus the check that the source can be created."""
        if not isinstance(config, Mapping):
            public = msg("service_bad_format")
            raise ConfigError(f"services.{sid}: a table was expected", public=public)
        d = dict(config)
        cid, cid_waf = d.pop("connection", None), d.pop("waf_connection", "")
        if not cid:
            public = msg("service_needs_connection")
            raise ConfigError(f"services.{sid}: connection is missing", public=public)
        having = self._live(tenant, cid)
        _only_from_server(d)
        d |= {**self.permissions.get(f"{tenant}/*", {}), **self.permissions.get(f"{tenant}/{sid}", {})}
        own = _keys(f"services.{sid}.source", d.pop("source", {}), SOURCE_KEYS - CONNECTION_ONLY)
        source = {"type": having["type"], **having["data"], **own}
        if having["secret_env"]:
            source["secret_env"] = having["secret_env"]
        applier = APPLIERS.get(str(d.get("waf")))
        waf_secret = having["secret_env"] if applier and having["type"] == applier.connection else ""
        if cid_waf:
            waf = self._live(tenant, cid_waf)
            if applier is None or waf["type"] != applier.connection:
                public = msg("waf_connection_only_cloudflare")
                text = f"services.{sid}.waf_connection: only a Cloudflare connection and WAF are accepted"
                raise ConfigError(text, public=public)
            waf_secret = waf["secret_env"]
        try:
            s = _service(sid, {**d, "source": source})
            create_source(s.source, {having["secret_env"]: "check"})  # does not open connections
        except (KeyError, TypeError, ValueError, AttributeError, OSError) as e:
            public = msg("service_values_not_valid")
            raise ConfigError(f"services.{sid}: some values are not valid", public=public) from e
        return replace(
            s,
            name=f"{tenant}/{sid}",
            tenant=tenant,
            waf_secret_env=waf_secret,
        )

    def services(self, tenant: str) -> list[dict[str, Any]]:
        q = "SELECT * FROM services WHERE tenant=? ORDER BY id"
        return [_service_row(f) for f in self.db.db.execute(q, (tenant,))]

    def service(self, tenant: str, sid: str) -> dict[str, Any]:
        f = self.db.db.execute("SELECT * FROM services WHERE tenant=? AND id=?", (tenant, sid)).fetchone()
        if f is None:
            raise NotFoundError(msg("service_missing", name=f"{tenant}/{sid}"))
        return _service_row(f)

    def add_service(self, tenant: str, sid: str, config: Mapping[str, Any]) -> Service:
        """``config`` is like a [services.x] table of the TOML, with ``connection`` instead of the address."""
        _ident("service", sid)
        with self.db.transaction():
            self.tenant(tenant)
            if self.db.db.execute("SELECT 1 FROM services WHERE tenant=? AND id=?", (tenant, sid)).fetchone():
                raise OAWError(msg("service_exists", name=f"{tenant}/{sid}"))
            s = self.build(tenant, sid, config)
            self._source_fits_waf(s)
            self.db.db.execute(
                "INSERT INTO services VALUES (?,?,?,1,?)",
                (tenant, sid, json.dumps(dict(config), ensure_ascii=False), int(time.time())),
            )
            detail = f"waf={s.waf}, connection={config.get('connection')}"
            self._audit("add", f"service:{tenant}/{sid}", detail)
        return s

    def update_service(
        self, tenant: str, sid: str, changes: Mapping[str, Any] | None = None, *, active: bool | None = None
    ) -> None:
        """Changes the given keys; with value None they are removed. Removal does not require it to be valid."""
        with self.db.transaction():
            current = self.service(tenant, sid)
            config = {**current["config"], **(changes or {})}
            config = {k: v for k, v in config.items() if v is not None}
            alive = current["active"] if active is None else bool(active)
            if alive or changes:
                built = self.build(tenant, sid, config)
                if {"waf", "connection"} & {k for k, v in (changes or {}).items() if current["config"].get(k) != v}:
                    self._source_fits_waf(built)
            _only_from_server(changes or {})
            if any(current["config"].get(k) != config.get(k) for k in _APPROVAL_KEYS):
                for pid in self.db.approved_not_applied(f"{tenant}/{sid}"):
                    self.db.invalidate(pid, self.actor, msg("history_approval_outdated"))
            self.db.db.execute(
                "UPDATE services SET config=?, active=? WHERE tenant=? AND id=?",
                (json.dumps(config, ensure_ascii=False), int(alive), tenant, sid),
            )
            action = "remove" if current["active"] and not alive else "change"
            detail = ", ".join([
                f"changed={','.join(sorted(changes or {}))}", *_changes(current["config"], config),
                *_changes({"active": current["active"]}, {"active": alive}),
            ])  # fmt: skip
            self._audit(action, f"service:{tenant}/{sid}", detail)

    def deactivate_service(self, tenant: str, sid: str) -> None:
        self.update_service(tenant, sid, active=False)


class ModelSettings:
    """The model connections of the server and which one each agent uses. What the file says cannot be changed here,
    only assigned."""

    def __init__(self, store: Store, base: Config, actor: str = "oaw"):
        self.db, self.base, self.actor = store, base, actor

    def own(self) -> dict[str, dict[str, Any]]:
        """Those entered in the console, as in [models.<name>]."""
        out = {}
        for f in self.db.db.execute("SELECT * FROM model_connections ORDER BY id"):
            secret = {"secret_env": f["secret_env"]} if f["secret_env"] else {}
            out[f["id"]] = {**json.loads(f["data"]), **secret}
        return {k: v for k, v in out.items() if k not in self.base.models}

    def all(self) -> dict[str, dict[str, Any]]:
        return {**self.base.models, **self.own()}

    def _one(self, cid: str) -> dict[str, Any]:
        if cid in self.base.models:
            raise ConfigError(msg("model_connection_from_file"))
        if (found := self.own().get(cid)) is None:
            raise NotFoundError(msg("model_connection_missing", name=cid))
        return found

    def _save(
        self, cid: str, data: Mapping[str, Any], with_secret: bool, action: str, changed: Mapping[str, Any]
    ) -> str:
        d = {
            k: v
            for k, v in _keys(f"models.{cid}", dict(data), CONNECTION_KEYS - {"secret_env"}).items()
            if v not in ("", None)
        }
        secret = model_secret_name(cid) if with_secret else ""
        if secret and any(
            c.get("secret_env") == secret for name, c in self.all().items() if name != cid
        ):  # two identifiers can give the same variable
            raise ConfigError(f"variable {secret} is already used elsewhere", public=_REPEATED)
        check_connection(cid, {**d, **({"secret_env": secret} if secret else {})})
        validate_url(connection_url(d), bool(d.get("allow_http")))
        self.db.db.execute(
            "INSERT INTO model_connections VALUES (?,?,?,?)"
            " ON CONFLICT (id) DO UPDATE SET data=excluded.data, secret_env=excluded.secret_env",
            (cid, json.dumps(d, ensure_ascii=False), secret, int(time.time())),
        )
        self.db.audit_admin(self.actor, action, f"model:{cid}", changed)
        return secret

    def add(self, cid: str, data: Mapping[str, Any], *, with_secret: bool) -> str:
        """Returns the name of the variable its key has to be stored in, or "" if it has none."""
        _ident("connection", cid)
        with self.db.transaction():
            if cid in self.all():
                raise OAWError(msg("model_connection_exists", name=cid))
            return self._save(cid, data, with_secret, "add", _visible_ones(data))

    def update(self, cid: str, data: Mapping[str, Any], *, new_secret: bool) -> str:
        """``data`` replaces the previous one."""
        with self.db.transaction():
            before = self._one(cid)
            had = bool(before.pop("secret_env", ""))
            shown = {"changes": "; ".join(_changes(_visible_ones(before), _visible_ones(data)))}
            return self._save(cid, data, had or new_secret, "change", shown | ({"key": "new"} if new_secret else {}))

    def remove(self, cid: str) -> None:
        with self.db.transaction():
            self._one(cid)
            if any(a and a["connection"] == cid for a in self.agents()[0].values()):
                raise OAWError(msg("model_connection_in_use"))
            self.db.db.execute("DELETE FROM model_connections WHERE id=?", (cid,))
            self.db.audit_admin(self.actor, "remove", f"model:{cid}")

    def agents(self) -> tuple[dict[str, dict[str, Any] | None], bool]:
        """Who does each role, and whether it was assigned in the console. If it was, it wins over the file."""
        rows = {f["role"]: f for f in self.db.db.execute("SELECT * FROM agents")}
        if not rows:
            return {r: self.base.agents.get(r) for r in AGENT_ROLES}, False
        out: dict[str, dict[str, Any] | None] = dict.fromkeys(AGENT_ROLES)
        known = self.all()
        for role, f in rows.items():
            if role in out and f["connection"] in known:  # one that left the file leaves its role empty
                out[role] = {"connection": f["connection"], "model": f["model"]}
        return out, True

    def assign(self, agents: Mapping[str, Any] | None) -> None:
        """The four roles, or None to go back to what the file says."""
        if agents is not None and set(agents) != set(AGENT_ROLES):
            raise ConfigError(msg("agents_not_valid"))
        with self.db.transaction():
            known = self.all()
            chosen = {r: validate_agent(r, agents[r], known) for r in AGENT_ROLES} if agents is not None else {}
            self.db.db.execute("DELETE FROM agents")
            for role, a in chosen.items():
                self.db.db.execute(
                    "INSERT INTO agents VALUES (?,?,?)", (role, *((a["connection"], a["model"]) if a else ("", "")))
                )
            shown = {r: f"{a['connection']}/{a['model']}" if a else "" for r, a in chosen.items()}
            self.db.audit_admin(self.actor, "change", "agents:server", shown or {"agents": "as in the file"})


MAIL_SERVER_SETTING = "mail_server"
# no client variable can be called like this: theirs have a client name between the two underscores
MAIL_SERVER_SECRET = "OAW_SECRET__MAIL_SERVER"


def mail_server(base: Config, store: Store) -> tuple[dict[str, Any], bool]:
    """The mail server of the platform and whether it was set in the console. The one of the file wins."""
    if base.mail_server:
        return base.mail_server, False
    stored = store.setting(MAIL_SERVER_SETTING)
    return (json.loads(stored), True) if stored else ({}, False)


def save_mail_server(store: Store, settings: Mapping[str, Any]) -> None:
    """``settings`` replaces what there was; empty removes it. Called inside a transaction."""
    if settings:
        store.set_setting(MAIL_SERVER_SETTING, json.dumps(settings, ensure_ascii=False))
    else:
        store.remove_setting(MAIL_SERVER_SETTING)
    # settings has no trigger: this is what tells the running server to read the configuration again
    store.set_setting("inventory", str(int(store.setting("inventory") or 0) + 1))


def soc_config(base: Config, store: Store) -> Config:
    """The general configuration plus the active inventory. A broken service is set aside, it does not bring down the rest."""
    inv = Inventory(store, permissions=base.permissions)
    services: dict[str, Service] = {}
    notifications: dict[str, list[dict[str, Any]]] = {}
    names = {c["id"]: c["name"] for c in inv.tenants()}
    errors: dict[str, str] = {}
    languages: dict[str, str] = {}
    for c in inv.tenants():
        if not c["active"]:
            continue
        notifications[c["id"]] = c["notifications"]
        languages[c["id"]] = c["language"]
        for row in inv.services(c["id"]):
            if not row["active"]:
                continue
            name = f"{c['id']}/{row['id']}"
            try:
                s = inv.build(c["id"], row["id"], row["config"])
            except OAWError as e:
                errors[name] = public_message(e)
                log.error("%s: cannot be watched: %s", name, e)
                continue
            services[name] = replace(s, use_llm=c["use_llm"])
    server, server_from_web = mail_server(base, store)
    models = ModelSettings(store, base)
    agents, from_web = models.agents()
    return replace(
        base,
        soc=True,
        models=models.all(),
        agents=agents,
        agents_from_web=from_web,
        models_from_web=frozenset(models.own()),
        services=services,
        tenant_notifications=notifications,
        tenant_names=names,
        errors=errors,
        tenant_languages=languages,
        mail_server=server,
        mail_server_from_web=server_from_web,
    )
