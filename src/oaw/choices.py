"""What a person may choose when approving: one of the rules the engine measured, and the action of the WAF.

Everything here is read from what the engine stored with the alert. A request names a rule by its position in
that list and an action by its name: no condition, value or expression ever comes from whoever decides. Alerts
raised before the engine stored these keys have one option, the rule proposed, and no recommendation.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from oaw.model import Rule
from oaw.networks import SHARED_EGRESS, network_of

KINDS = ("proposed", "narrower", "wider")
LEVELS = ("observe", "challenge", "block")  # watch in log mode, a check a person passes, strong evidence
MAX_OPTIONS = 3
_CODE = re.compile(r"[a-z][a-z0-9_]{0,59}")
_FIGURES = ("coverage_pct", "collateral_pct_max", "past_traffic_matched_pct")


@dataclass(frozen=True)
class Option:
    """A rule the engine measured against the attack and against the past traffic."""

    index: int
    kind: str
    rule: Rule
    coverage_pct: float | None = None  # of the attack
    collateral_pct_max: float | None = None  # upper bound of the normal traffic it would touch
    past_traffic_matched_pct: float | None = None  # of the past traffic, as observed

    def figures(self) -> dict[str, float]:
        return {k: v for k in _FIGURES if (v := getattr(self, k)) is not None}


def _pct(x: Any, scale: float = 1.0) -> float | None:
    if isinstance(x, bool) or not isinstance(x, int | float) or not 0 <= x * scale <= 100:
        return None
    return round(float(x) * scale, 3)


def proposed_rule(p: Mapping[str, Any]) -> Rule | None:
    """The rule the engine proposed, whatever was chosen afterwards."""
    rule: Rule | None = p.get("proposed_rule") or p["rule"]
    return rule


def options(p: Mapping[str, Any]) -> list[Option]:
    """The rules to choose from: the one proposed first, then those the engine stored as narrower or wider.

    An entry of another shape (older alerts keep under the same key the combinations that were discarded), with a
    value that is not valid or equal to one already listed is left out, so a position always means the same rule.
    """
    first = proposed_rule(p)
    if first is None:
        return []
    data = p["data"]
    before = (data.get("choice") or {}).get("proposed") or data  # the figures of the proposed rule
    figures: dict[str, float | None] = {
        "coverage_pct": _pct(before.get("coverage"), 100),
        "collateral_pct_max": _pct(before.get("collateral_upper"), 100),
        "past_traffic_matched_pct": _pct(before.get("collateral"), 100),
    }
    rest: list[tuple[str, Rule, dict[str, float | None]]] = []
    stored = data.get("rule_options")
    for x in stored if isinstance(stored, list) else ():
        if not isinstance(x, Mapping) or not isinstance(x.get("rule"), Mapping) or x.get("kind") not in KINDS:
            continue
        try:
            rule = Rule.of(x["rule"])
        except (ValueError, TypeError):
            continue
        own = {k: _pct(x.get(k)) for k in _FIGURES}
        if rule == first:
            figures = {k: own[k] if own[k] is not None else v for k, v in figures.items()}
        elif x["kind"] != "proposed" and all(rule != r for _, r, _ in rest):
            rest.append((x["kind"], rule, own))
    out = [Option(0, "proposed", first, **figures)]
    out += [Option(i, kind, rule, **own) for i, (kind, rule, own) in enumerate(rest[: MAX_OPTIONS - 1], 1)]
    return out


def recommendation(data: Mapping[str, Any]) -> dict[str, Any] | None:
    """The level the engine recommends and its reasons as codes, or None if it stored none (or an older kind)."""
    x = data.get("advice")
    if not isinstance(x, Mapping) or x.get("level") not in LEVELS:
        return None
    reasons = x.get("reasons")
    codes = [r for r in (reasons if isinstance(reasons, list) else ()) if isinstance(r, str) and _CODE.fullmatch(r)]
    return {"level": x["level"], "reasons": codes[:8]}


def shared_network(p: Mapping[str, Any], rule: Rule | None = None) -> dict[str, Any] | None:
    """The shared egress network the rule reaches, if any: unrelated people leave through its addresses.

    The rule names it, or the engine recorded that the traffic behind the alert comes from one. ``matched_pct`` is
    the share of what that network did before that the rule would have matched; None when it was not measured,
    as for any rule other than the proposed one.
    """
    rule = rule or p["rule"]
    if rule is None:
        return None
    # each rule has its own figures; an option stored without them is held to those of the rule proposed
    seen, own = p["data"].get("network"), rule == proposed_rule(p)
    if not own:
        stored = p["data"].get("rule_options")
        for x in stored if isinstance(stored, list) else ():
            if isinstance(x, Mapping) and x.get("rule") == rule.as_dict() and isinstance(x.get("network"), Mapping):
                seen, own = x["network"], True
                break
    net: Mapping[str, Any] = seen if isinstance(seen, Mapping) else {}
    asn = rule.as_dict().get("asn")
    if asn not in SHARED_EGRESS:
        asn = net.get("asn") if net.get("shared_egress") is True else None
    if type(asn) is not int or asn not in SHARED_EGRESS:
        return None
    measured = own and asn == net.get("asn")
    return {
        "asn": asn, "name": network_of(asn)[0],
        "matched_pct": _pct(net.get("matched_pct")) if measured else None,
        "history_requests": net.get("history_requests") if measured and type(net.get("history_requests")) is int else None,
    }  # fmt: skip
