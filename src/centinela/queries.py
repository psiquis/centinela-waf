"""Field templates and starting queries for each SIEM. It is the only place where they are written."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any

from centinela.errors import ConfigError
from centinela.messages import coded, join, msg
from centinela.model import EVENT_FIELDS, REQUIRED
from centinela.sources import FIELD_TEMPLATES, either_field

DOMAIN = re.compile(r"(?=.{4,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+")
INDEX = re.compile(r"[A-Za-z0-9_.*:-]{1,100}")
LOG_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_.()-]{0,99}")
UNVERIFIED = msg("template_unverified")
_PARAMS = ("ip", "asn", "ja4", "ua", "waf_action")  # they may come empty without losing the record

# identifier -> (name, field that carries the domain, verified, note)
_INFO: dict[str, tuple[str, str, bool, str]] = {
    "cloudflare": ("Cloudflare Logpush (http_requests)", "ClientRequestHost", True, ""),
    "akamai": ("Akamai DataStream 2", "reqHost", False, ""),
    "aws_alb": (
        msg("template_name_aws_alb"), "domain_name", False,
        msg("template_note_aws_alb"),
    ),
    "cloudfront": (msg("template_name_cloudfront"), "x-host-header", False, msg("template_note_cloudfront")),
    "azure_fd": (
        "Azure Front Door (FrontDoorAccessLog)", "properties.hostName", False,
        msg("template_note_azure_fd"),
    ),
    "f5_xc": ("F5 Distributed Cloud", "authority", False, ""),
    "normalized": (msg("template_name_normalized"), "host", True, ""),
}  # fmt: skip


def templates() -> list[dict[str, Any]]:
    out = []
    for ident, (name, domain, verified, note) in _INFO.items():
        field_names = FIELD_TEMPLATES[ident]
        notes = [x for x in ("" if verified else UNVERIFIED, note) if x]
        out.append({
            "id": ident, **coded("name", name), "fields": field_names, "domain_field": domain, "verified": verified,
            "to_fill": [c for c in EVENT_FIELDS if c not in field_names], "required_fields": list(REQUIRED),
            **coded("notification", join(*notes) if len(notes) > 1 else next(iter(notes), "")),
        })  # fmt: skip
    return out


def _xql(field_name: str) -> str:
    return field_name if re.fullmatch(r"[A-Za-z_]\w*", field_name) else f"`{field_name}`"


def query(
    kind: str, template: str, index_name: str, domain: str, *, domain_field: str = "", time_field: str = ""
) -> dict[str, Any]:
    """The ``source`` keys to read one domain. Nothing that comes in can close a quote."""
    if template not in _INFO:
        raise ConfigError(f"unknown template: {template}", public=msg("field_format_not_valid"))
    if not INDEX.fullmatch(index_name):
        raise ConfigError(msg("index_required"))
    if not DOMAIN.fullmatch(domain):
        raise ConfigError(msg("domain_not_valid", domain=domain[:60]))
    field_name = domain_field or _INFO[template][1]
    if not field_name or not LOG_FIELD.fullmatch(field_name):
        raise ConfigError(msg("domain_field_required"))
    field_names = {k: v for k, v in FIELD_TEMPLATES[template].items() if k != "n"}
    if kind == "splunk":
        renames = ", ".join(f'"{v}" AS {k}' for k, v in field_names.items() if k != v)
        empties = " ".join(k for k in field_names if k in _PARAMS)
        lines = [f'search index={index_name} {field_name}="{domain}"']
        lines += [f"| rename {renames}"] if renames else []
        lines += [
            f'| fillnull value="" {empties}',
            "| bin _time span={step}s",
            f"| stats count AS n BY _time {' '.join(field_names)}",
        ]
        return {"template": "normalized", "query": "\n".join(lines)}
    if kind == "xsiam":
        by = ", ".join(_xql(v) for v in field_names.values())
        text = f'dataset = {index_name}\n| filter {_xql(field_name)} = "{domain}"\n| comp count() as n by {by}'
        return {"template": template, "query": text}
    if kind == "opensearch":
        return {
            "template": template, "index": index_name, "time_field": time_field or "@timestamp",
            "filter": {"term": {field_name if field_name.endswith(".keyword") else f"{field_name}.keyword": domain}},
        }  # fmt: skip
    raise ConfigError(f"there is no query for {kind}", public=msg("source_without_query"))


def _clean(value: str | int) -> str:
    return "".join(c for c in str(value) if c.isprintable() and c not in '"\\`*')


def _both(kind: str, name: str, value: Any) -> dict[str, Any]:
    name = name.removesuffix(".keyword")
    return {"bool": {"should": [{kind: {name: value}}, {kind: {f"{name}.keyword": value}}], "minimum_should_match": 1}}


def investigate(
    source: dict[str, Any], field_names: dict[str, str], conditions: dict[str, str | int], since: int, until: int
) -> str:
    """A query ready to paste into the SIEM with the traffic of an alert. "" if the source has none.

    It starts from the query or filter of the service, so it respects its index and its domain. Conditions
    whose field is not in the template are left out.
    """
    kind = source.get("type")
    usable = {k: _clean(v) for k, v in conditions.items() if field_names.get(k)}
    if kind == "splunk":
        base = []
        for line in str(source.get("query", "")).strip().splitlines():
            if line.lstrip().startswith(("| stats", "| bin")):
                break
            base.append(line)
        if not base:
            return ""
        base[0] += f" earliest={since} latest={until}"
        pattern = {"ua": "*{}*", "path": "{}*"}
        base += [f'| search {field_names[k]}="{pattern.get(k, "{}").format(v)}"' for k, v in usable.items()]
        return "\n".join([*base, "| head 1000"])
    if kind == "xsiam":
        base = []
        for line in str(source.get("query", "")).strip().splitlines():
            if line.lstrip().startswith("| comp"):
                break
            base.append(line)
        for k, v in usable.items():
            if k == "asn":
                base.append(f"| filter {_xql(field_names[k])} = {int(v)}")
            else:
                operator = "contains" if k in ("ua", "path") else "="
                base.append(f'| filter {_xql(field_names[k])} {operator} "{v}"')
        period = f"// period: {_date(since)} to {_date(until)} (choose it in the time picker)"
        return "\n".join([period, *base, "| limit 1000"]) if base else ""
    if kind == "opensearch":
        elapsed = str(source.get("time_field") or "@timestamp")
        read_span = {"gte": since * 1000, "lt": until * 1000, "format": "epoch_millis"}
        filters: list[Any] = [{"range": {elapsed: read_span}}]
        if source.get("filter"):
            filters.append(either_field(source["filter"]))
        for k, v in usable.items():
            if k == "asn":
                filters.append({"term": {field_names[k]: int(v)}})
            elif k == "ua":
                filters.append(_both("wildcard", field_names[k], f"*{v}*"))
            elif k == "path":
                filters.append(_both("prefix", field_names[k], v))
            else:
                filters.append(_both("term", field_names[k], v))
        body = {"size": 100, "query": {"bool": {"filter": filters}}}
        return f"POST /{source.get('index', '*')}/_search\n{json.dumps(body, indent=2, ensure_ascii=False)}"
    return ""


def _date(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%d %H:%M UTC")
