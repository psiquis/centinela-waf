"""Checks the rules OAW writes against the request definitions that each vendor publishes on GitHub.

    python tools/check_waf_schemas.py            # downloads into a temporary directory and checks
    python tools/check_waf_schemas.py --cache D  # keeps the downloads in D

Every WAF that has a definition gets every combination of its conditions and actions compiled and checked: field
names, required fields, types, listed values, lengths, ranges and patterns, as far as the definition states them.
Passing means that the shape agrees with the published definition. It is **not** a verification: the product can
still refuse the rule, or read it differently. Only pasting it into the product settles that (docs/verify-a-waf.md).

It imports OAW's renderers, so install the project first (``pip install -e .``); it needs nothing else. Not part of
the test suite, because it needs the network.
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
import sys
import tempfile
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from oaw.waf import REGISTRY

# repository, commit (pinned, so that the same run gives the same answer) and path
SOURCES = {
    "aws": ("boto/botocore", "d5523f5a7dd3c4354bf1a95f19c201ad8a213151", "botocore/data/wafv2/2019-07-29/service-2.json"),
    "gcp_armor": ("googleapis/google-api-python-client", "e119682340948521b5ab61113279c93f254a990d",
                  "googleapiclient/discovery_cache/documents/compute.v1.json"),
    "azure_fd": ("Azure/azure-rest-api-specs", "d3bcbfaa6d922b52f8e7a49268b234e3930c628b",
                 "specification/frontdoor/resource-manager/Microsoft.Network/FrontDoor/stable/2026-04-01/openapi.json"),
    "azure_appgw": ("Azure/azure-rest-api-specs", "d3bcbfaa6d922b52f8e7a49268b234e3930c628b",
                    "specification/network/resource-manager/Microsoft.Network/Network/stable/2025-03-01/"
                    "webapplicationfirewall.json"),
    "akamai": ("akamai/akamai-apis", "9105c85a088f259eebdfa121fc4c3aaafc69a501", "apis/appsec/v1/openapi.json"),
    "imperva": ("imperva/imperva-web-api-composer", "24d942e54669a435764a1d2fd5c59e7877ec81f1",
                "src/assets/cwaf/json/cloud-waf-api-v2.json"),
}  # fmt: skip
WITHOUT = {
    "cloudflare": "tried against the product",
    "fastly": "no machine-readable definition of the rule is published",
    "f5_xc": "its API definition is not published on GitHub or a package index",
    "f5_bigip": "an iRule is code, not a document with a definition",
}
VALUES: dict[str, Any] = {
    "ja4": "t13d1516h2_8daaf6152771_b186095e22b6",
    "asn": 64500,
    "method": "POST",
    "ua": "python-requests/2.31",
    "path": "/wp-login.php",
}
KINDS: dict[str, Callable[[Any], bool]] = {
    "object": lambda x: isinstance(x, dict),
    "structure": lambda x: isinstance(x, dict),
    "map": lambda x: isinstance(x, dict),
    "array": lambda x: isinstance(x, list),
    "list": lambda x: isinstance(x, list),
    "string": lambda x: isinstance(x, str),
    "blob": lambda x: isinstance(x, str),  # the JSON editor of AWS takes the text, its SDKs the bytes
    "integer": lambda x: isinstance(x, int) and not isinstance(x, bool),
    "long": lambda x: isinstance(x, int) and not isinstance(x, bool),
    "boolean": lambda x: isinstance(x, bool),
    "number": lambda x: isinstance(x, (int, float)) and not isinstance(x, bool),
}


def check(value: Any, schema: dict[str, Any], names: dict[str, Any], at: str = "rule") -> list[str]:
    """What in ``value`` disagrees with ``schema``. ``names`` holds the schemas that references point to."""
    while "$ref" in schema or "shape" in schema:
        schema = names[schema.get("shape") or schema["$ref"].rsplit("/", 1)[-1]]
    out: list[str] = []
    for part in schema.get("allOf", ()):
        out += check(value, {**part, "additionalProperties": True}, names, at)
    for key in ("oneOf", "anyOf"):
        if key in schema:
            tries = [check(value, x, names, at) for x in schema[key]]
            return out if any(not x for x in tries) else out + min(tries, key=len)
    members = schema.get("properties") or schema.get("members")
    kind = schema.get("type") or ("object" if members else None)
    if kind in KINDS and not KINDS[kind](value):
        return [*out, f"{at}: {kind} expected, got {value!r}"]
    if isinstance(value, dict):
        members = members or {}
        for extra in sorted(set(value) - set(members)):
            if members and "allOf" not in schema:
                out.append(f"{at}.{extra}: no such field in the definition")
        out += [f"{at}.{x}: required and absent" for x in schema.get("required", ()) if x not in value]
        for key, item in value.items():
            if key in members:
                out += check(item, members[key], names, f"{at}.{key}")
    if isinstance(value, list):
        item_schema = schema.get("items") or schema.get("member") or {}
        for i, item in enumerate(value):
            out += check(item, item_schema, names, f"{at}[{i}]")
    if "enum" in schema and not isinstance(value, (dict, list)) and value not in schema["enum"]:
        out.append(f"{at}: {value!r} is not one of the listed values")
    if isinstance(value, (str, list)):
        low, high = schema.get("minLength", schema.get("min")), schema.get("maxLength", schema.get("max"))
        if (low is not None and len(value) < low) or (high is not None and len(value) > high):
            out.append(f"{at}: length {len(value)} is outside {low}..{high}")
        if isinstance(value, str) and "pattern" in schema:
            try:
                if not re.search(schema["pattern"], value):
                    out.append(f"{at}: {value!r} does not match {schema['pattern']}")
            except re.error:  # a pattern in the dialect of another language
                pass
    elif isinstance(value, int) and not isinstance(value, bool):
        low, high = schema.get("minimum", schema.get("min")), schema.get("maximum", schema.get("max"))
        if (low is not None and value < float(low)) or (high is not None and value > float(high)):
            out.append(f"{at}: {value} is outside {low}..{high}")
    return out


def root(waf: str, doc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """The definition of one rule inside a vendor document, and the names it refers to."""
    if waf == "aws":
        return doc["shapes"]["Rule"], doc["shapes"]
    if waf == "gcp_armor":
        return doc["schemas"]["SecurityPolicyRule"], doc["schemas"]
    if waf == "azure_fd":
        return doc["definitions"]["CustomRule"], doc["definitions"]
    if waf == "azure_appgw":
        return doc["definitions"]["WebApplicationFirewallCustomRule"], doc["definitions"]
    if waf == "akamai":
        body = doc["paths"]["/configs/{configId}/custom-rules"]["post"]["requestBody"]
        return body["content"]["application/json"]["schema"], doc["components"]["schemas"]
    return doc["definitions"]["Rule"], doc["definitions"]


def rules(waf: str) -> list[tuple[str, dict[str, Any]]]:
    """Every rule the renderer of ``waf`` can write: each set of its conditions with each of its actions."""
    spec = REGISTRY[waf]
    start = datetime(2027, 1, 1, 12, tzinfo=UTC)
    out = []
    for size in range(1, len(spec.conditions) + 1):
        for chosen in itertools.combinations(spec.conditions, size):
            for action in spec.actions:
                rule = {c: VALUES[c] for c in chosen}
                options = {"action": action.name, "start": start}
                compiled = spec.compile_rule(rule, "oaw-0123abcd", options, start + timedelta(hours=1))
                out.append((f"{'+'.join(chosen)} / {action.name}", json.loads(compiled.body)))
    return out


def fetch(waf: str, cache: Path) -> dict[str, Any]:
    repository, commit, path = SOURCES[waf]
    target = cache / f"{waf}-{commit[:12]}.json"
    if not target.exists():
        with urllib.request.urlopen(
            f"https://raw.githubusercontent.com/{repository}/{commit}/{path}", timeout=120
        ) as r:
            target.write_bytes(r.read())
    doc: dict[str, Any] = json.loads(target.read_text(encoding="utf-8-sig"))
    return doc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cache", type=Path, help="directory that keeps the downloaded definitions")
    args = parser.parse_args()
    cache = args.cache or Path(tempfile.mkdtemp(prefix="oaw-schemas-"))
    cache.mkdir(parents=True, exist_ok=True)
    failed = 0
    for waf in SOURCES:
        schema, names = root(waf, fetch(waf, cache))
        found: dict[str, str] = {}
        written = rules(waf)
        for label, rule in written:
            for problem in check(rule, schema, names):
                found.setdefault(problem, label)
        failed += bool(found)
        print(f"{waf}: {len(written)} rules, {len(found) or 'no'} disagreement{'' if len(found) == 1 else 's'}")
        for problem, label in found.items():
            print(f"  {problem}   (first in: {label})")
    for waf, why in WITHOUT.items():
        print(f"{waf}: not checked, {why}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
