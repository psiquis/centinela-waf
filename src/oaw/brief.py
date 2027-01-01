"""The brief of an alert: what happened, whether it looks like an attack, why this rule and what to check.

``summary`` reduces a stored alert to figures and labels from closed lists: it is the only thing a model receives
and the only thing the brief written without a model uses. What the client controls (addresses, full paths,
User-Agent, JA4 value) never gets into it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict
from typing import Any

from oaw.brief_texts import say
from oaw.engine import Option, Result
from oaw.messages import coded
from oaw.model import METHODS, PATH_RE, UA_TOKEN, Rule
from oaw.networks import network_of

ROLES_OF_FIELD = {
    "ja4": "client fingerprint", "asn": "network", "ua": "tool family", "method": "method", "path": "path prefix",
}  # fmt: skip
SHORT_NAMES = {"ja4": "JA4", "asn": "ASN {}", "ua": "User-Agent {}", "method": "{}", "path": "{}"}
SIGNALS = {
    "errors": "many 4xx errors",
    "many_paths": "nearly every request goes to a different path",
    "probing": "it looks for paths that do not exist",
    "sensitive_path": "it insists on a sensitive path",
    "no_static_assets": "it does not load static files, as a browser would",
}
_MEASURES = (
    "requests", "share_pct", "clients", "top_client_pct", "distinct_paths", "pct_4xx", "pct_probing", "pct_static",
    "pct_5xx",
)  # fmt: skip
VOLUME_ALERT, NOT_ANALYZED = "volume_alert", "window_not_analyzed"
LIMITS = {"headline": 140, "what_changed": 600, "rule_rationale": 500, "impact": 400, "no_rule_note": 400,
          "if_ignored": 250, "point": 250, "hypothesis": 160, "assessment": 300, "check": 250, "reason": 250}  # fmt: skip


def stored_data(res: Result) -> dict[str, Any]:
    """What an alert keeps of the analysis: ``summary`` reads it back."""
    return {
        "shifts": [asdict(x) for x in res.shifts], "signals": res.signals, "measurements": res.measurements,
        "focus": res.focus.as_dict() if res.focus else {}, "coverage": res.coverage, "matches": res.matches, "collateral": res.collateral,
        "collateral_upper": res.collateral_upper, "alternatives": [asdict(x) for x in res.alternatives],
        **({"bound": res.bound} if res.bound else {}), **({"network": res.network} if res.network else {}),
        **({"recommendation": res.recommendation} if res.recommendation else {}), **coded("reason", res.reason),
        **({"coverage_of": "failures"} if res.by_failures and res.rule else {}),
        **({"rule_options": [_option(x) for x in res.options], "advice": res.advice} if res.rule else {}),
    }  # fmt: skip


def _option(x: Option) -> dict[str, Any]:
    """A rule a person may choose instead of the proposed one, as the console and the API read it."""
    return {
        "rule": x.rule.as_dict(), "coverage_pct": _pct(x.coverage, 1), "collateral_pct_max": _pct(x.collateral_upper, 3),
        "past_traffic_matched_pct": _pct(x.collateral, 3), "kind": x.kind, "network": x.network,
    }  # fmt: skip


class Labels:
    """JA4 values leave as ``fingerprint_N``. The map to go back stays here."""

    def __init__(self) -> None:
        self.names: dict[str, str] = {}

    def of(self, field: str, value: Any) -> str:
        """The value as a model may see it, or "" if it is not of a closed list."""
        if field == "ja4":
            return self.names.setdefault(str(value), f"fingerprint_{len(self.names) + 1}")
        if field == "asn" and isinstance(value, int):
            return f"AS{value}"
        pattern = {"ua": UA_TOKEN, "path": PATH_RE}.get(field)
        known = value in METHODS if field == "method" else bool(pattern and pattern.fullmatch(str(value)))
        return str(value) if known else ""

    def restore(self, text: str, language: str, *, short: bool = False) -> str:
        """Puts the fingerprints back in a text already checked. ``short``: without the value, for a headline."""
        values = {name: value for value, name in self.names.items()}

        def real(m: re.Match[str]) -> str:
            value = values.get(f"fingerprint_{m[1]}")
            if value is None:
                return m[0]
            return (
                ("una misma huella de cliente" if language == "es" else "one client fingerprint")
                if short
                else f"JA4 {value}"
            )

        return re.sub(r"\b(?:fingerprint|huella)[ _-](\d+)\b", real, text, flags=re.IGNORECASE)


def codes(data: Mapping[str, Any]) -> list[str]:
    """The codes of the reason of an alert, also those joined in one message."""
    if data.get("reason_code") == "joined":
        return [str(x.get("code", "")) for x in (data.get("reason_params") or {}).get("parts", ())]
    return [str(data["reason_code"])] if data.get("reason_code") else []


def _pct(x: Any, decimals: int = 2) -> float:
    return round(100 * float(x or 0), decimals)


def _conditions(rule: Mapping[str, Any], labels: Labels) -> list[dict[str, Any]]:
    out = [{"field": ROLES_OF_FIELD[k], "value": labels.of(k, v)} for k, v in rule.items() if k in ROLES_OF_FIELD]
    return [x for x in out if x["value"]]


def _alternatives(data: Mapping[str, Any], labels: Labels) -> list[dict[str, Any]]:
    # the combinations that were discarded; the rules a person may choose from share the key and are not these
    discarded = [x for x in data.get("alternatives") or () if isinstance(x, Mapping) and "conditions" in x]
    return [
        {"conditions": _conditions(x["conditions"], labels), "discarded_because": str(x["reason"]),
         "coverage_pct": _pct(x["coverage"], 1), "collateral_pct_max": _pct(x["collateral_upper"], 3)}
        for x in discarded[:3]
    ]  # fmt: skip


def summary(
    data: Mapping[str, Any], rule: Rule | None = None, others: Sequence[Mapping[str, Any]] = ()
) -> tuple[dict[str, Any], Labels]:
    """The only thing a model sees, and the names it needs to be read back.

    ``data`` is what is stored with the alert. ``others`` are the rules that complete this one, if it is a set.
    """
    labels, facts = Labels(), dict(data.get("facts") or {})
    changes = []
    for s in list(data.get("shifts") or ())[:8]:
        value = labels.of(s["field"], s["value"])
        if not value:
            continue
        x: dict[str, Any] = {"field": ROLES_OF_FIELD[s["field"]], "value": value}
        if s["field"] == "asn" and (name := network_of(int(s["value"]))[0]):
            x["network_name"] = name
        before, now = _pct(s["before"]), _pct(s["now"], 1)
        x |= {"before_pct": before, "now_pct": now}
        changes.append(x)
    given = data.get("measurements") or {}
    measures = {k: given[k] for k in _MEASURES if given.get(k) is not None}
    if not measures.get("clients"):  # without addresses there is no telling how many there are
        measures.pop("clients", None), measures.pop("top_client_pct", None)
    if door := labels.of("path", given.get("sensitive_path")):
        measures["sensitive_path"] = door
    out: dict[str, Any] = {
        "window_minutes": facts.get("window_minutes", 0), "history_days": facts.get("history_days", 0),
        "changes": changes, "group": _conditions(data.get("focus") or {}, labels), "signals": [SIGNALS[k] for k, v in (data.get("signals") or {}).items() if v and k in SIGNALS],
        "measurements": measures,
    }  # fmt: skip
    if v := data.get("volume"):
        out["volume"] = {
            "what": "4xx errors" if v["type"] == "errors" else "requests", "now": v["now"], "usual": v["median"],
            "times_the_usual": v["factor"],
        }  # fmt: skip
        if path := labels.of("path", v["path"]):
            out["volume"]["sensitive_path"] = path
    if rule is not None:
        out["rule"] = {
            "conditions": _conditions(rule.as_dict(), labels), "coverage_pct": _pct(data.get("coverage"), 1),
            "past_traffic_matched_pct": _pct(data.get("collateral"), 3),
            "collateral_pct_max": _pct(data.get("collateral_upper"), 3),
            "action": facts.get("action", "log"), "expiry_hours": facts.get("expiry_hours", 24),
            "alternatives": _alternatives(data, labels),
        }  # fmt: skip
        if data.get("coverage_of") == "failures":
            out["rule"]["coverage_is_of_failures"] = True  # of the 4xx in excess, not of the requests in excess
        if (data.get("bound") or {}).get("no_history"):
            out["rule"]["never_seen_before"] = (
                True  # the bound then says how long the history is, not what the rule does
            )
        if size := (data.get("rule_set") or {}).get("rules"):
            out["rule"]["rule_set_size"] = size
            out["rule"]["rule_set_coverage_pct"] = _pct(data["rule_set"]["coverage"], 1)
        if others:
            out["rule"]["other_rules_of_the_set"] = [
                {"conditions": _conditions(x["conditions"], labels), "coverage_pct": _pct(x["coverage"], 1),
                 "collateral_pct_max": _pct(x["collateral_upper"], 3)}
                for x in others
            ]  # fmt: skip
    else:
        out["no_rule_reason"] = codes(data) or ["volume_only" if "volume" in out else "not_given"]
        if tried := _alternatives(data, labels):
            out["discarded_rules"] = tried
    if n := data.get("network"):
        out["network"] = {
            "name": network_of(int(n["asn"]))[0] or f"AS{int(n['asn'])}", "shared_egress": bool(n["shared_egress"]),
            "history_requests": int(n["history_requests"]),
        }  # fmt: skip
        if "matched_pct" in n:
            out["network"] |= {"matched_pct": float(n["matched_pct"]), "nothing_else_sets_apart": not n["sets_apart"]}
    if data.get("recommendation") == "rate_limit":
        out["recommendation"] = "limit the requests per address first"
    for key in ("known_actor_present", "deployment_window", "volume_only"):
        out[key] = bool(facts.get(key))
    for key in ("waf_already_mitigated_pct", "similar_on_other_services"):
        if facts.get(key) is not None:
            out[key] = facts[key]
    return out, labels


# --- what the engine says by itself --------------------------------------------------


def strength(data: Mapping[str, Any], has_rule: bool) -> str:
    """How much the engine alone supports an attack: "strong", "medium" or "weak"."""
    signals, m = sum(bool(v) for v in (data.get("signals") or {}).values()), data.get("measurements") or {}
    shared = (data.get("network") or {}).get("shared_egress")
    telling = max(m.get("pct_4xx", 0), m.get("pct_probing", 0)) >= 50
    if (
        has_rule
        and not shared  # whoever shares that exit with the attacker is reached too: never the strongest case
        and signals >= 3
        and telling
        and data.get("coverage", 0) >= 0.8
        and data.get("collateral_upper", 1) <= 0.0005
    ):
        return "strong"
    return "medium" if (has_rule or signals >= 3) and signals >= 2 else "weak"


def engine_verdict(data: Mapping[str, Any], has_rule: bool) -> tuple[str, str]:
    """Without a second opinion it is never "benign" and never of high confidence."""
    if not has_rule:
        return "unsure", "low"
    return "attack", "medium" if strength(data, has_rule) == "strong" else "low"


# --- the brief without a model -------------------------------------------------------


def number(x: float, language: str, decimals: int = 0) -> str:
    text = f"{x:,.{decimals}f}"
    if decimals:
        text = text.rstrip("0").rstrip(".")
    return text.translate({ord(","): ".", ord("."): ","}) if language == "es" else text


def percent(x: float, language: str) -> str:
    """As many decimals as the figure deserves: 41%, 4.2%, 0.12%, 0.019%."""
    decimals = 0 if x >= 10 or x == 0 else 1 if x >= 1 else 2 if x >= 0.1 else 3
    if 99.5 <= x < 100:
        decimals = 1
    return number(x, language, decimals) + ("\u00a0%" if language == "es" else "%")


class _Writer:
    """Fills in the sentences of ``brief_texts`` from the summary of one alert."""

    def __init__(self, facts: Mapping[str, Any], decision: str, cause: str, language: str, action: str):
        self.f, self.lang, self.decision, self.cause, self.action = facts, language, decision, cause, action
        self.m = facts["measurements"]
        self.rule: dict[str, Any] = facts.get("rule") or {}
        needs = {
            "errors": "pct_4xx",
            "probing": "pct_probing",
            "many_paths": "distinct_paths",
            "no_static_assets": "pct_static",
        }
        # an older alert may have the signal without its figure: there is nothing to say about it then
        self.signals = {k for k, text in SIGNALS.items() if text in facts["signals"] and needs.get(k, k) in self.m}

    def say(self, key: str, **values: Any) -> str:
        return say(self.lang, key, **values)

    def n(self, x: float) -> str:
        return number(x, self.lang)

    def pct(self, x: float) -> str:
        return percent(x, self.lang)

    def who(self, conditions: Sequence[Mapping[str, Any]], *, many: bool = False) -> str:
        field_of = {role: field for field, role in ROLES_OF_FIELD.items()}
        parts = []
        for c in conditions:
            field = field_of[c["field"]]
            value = c["value"]
            if name := c.get("network_name") or (field == "asn" and network_of(int(value[2:]))[0]):
                value = f"{value} ({name})"
            parts.append(self.say(("many_" if many else "") + field, value=value))
        joint = self.say("and")
        return ", ".join(parts[:-1]) + joint + parts[-1] if len(parts) > 1 else "".join(parts)

    # what happened

    def _origin(self) -> str:
        """Which network the group is, and from how many addresses if they are few."""
        n = self.m.get("clients", 0)
        few = "" if not n or n > 5 else self.say("head_ip" if n == 1 else "head_ips", n=n)
        network = next((c["value"] for c in self.f["group"] if c["field"] == ROLES_OF_FIELD["asn"]), "")
        if not network and not few:
            return ""
        return self.say("head_from", who=f"{network} ({few})" if network and few else network or few)

    def _to(self, door: str) -> str:
        """The signal only says that most of the group goes there, unless the path is what defines the group."""
        defined = {"field": ROLES_OF_FIELD["path"], "value": door} in self.f["group"]
        return self.say("head_to" if defined else "head_mostly_to", path=door)

    def headline(self) -> str:
        m, v = self.m, self.f.get("volume")
        if self.decision == NOT_ANALYZED:
            return self.say("head_too_big" if self.cause == "volume" else "head_unreadable")
        if v and self.decision == VOLUME_ALERT:
            path, times = v.get("sensitive_path"), number(v["times_the_usual"], self.lang, 1)
            key = "head_volume" if not path else "head_volume_errors" if v["what"] != "requests" else "head_volume_path"
            return self.say(key, times=times, path=path)
        n = self.n(m.get("requests", 0))
        door = m.get("sensitive_path")
        if door and "errors" in self.signals:
            text = self.say("head_door_errors", pct=self.pct(m["pct_4xx"]), n=n, to=self._to(door))
            return text.rstrip(",") + self._origin()
        if door and self.f["window_minutes"]:
            return self.say("head_door", n=n, to=self._to(door), minutes=self.f["window_minutes"]) + self._origin()
        if "probing" in self.signals and 2 * m["pct_probing"] >= m.get("pct_4xx", 0):
            return self.say("head_probing", pct=self.pct(m["pct_probing"]), n=n) + self._origin()
        if "errors" in self.signals:
            return self.say("head_errors", pct=self.pct(m["pct_4xx"]), n=n) + self._origin()
        if self.f["changes"]:
            x = self.f["changes"][0]
            key = "head_shift" if x["before_pct"] else "head_new"
            return self.say(key, now=self.pct(x["now_pct"]), before=self.pct(x["before_pct"]), who=self.who([x]))
        return self.say("head_plain")

    def _shift(self, x: Mapping[str, Any]) -> str:
        key = "shift" if x["before_pct"] else "shift_new"
        days = self.f["history_days"]
        return self.say(key, now=self.pct(x["now_pct"]), before=self.pct(x["before_pct"]), who=self.who([x]), days=days)

    def what_changed(self) -> str:
        if self.decision == NOT_ANALYZED:
            return self.say("not_analyzed_volume" if self.cause == "volume" else "not_analyzed_unreadable")
        m, out = self.m, []
        if (v := self.f.get("volume")) and self.decision == VOLUME_ALERT:
            path = v.get("sensitive_path")
            key = "volume" if not path else "volume_errors" if v["what"] != "requests" else "volume_path"
            out.append(self.say(key, now=self.n(v["now"]), usual=self.n(v["usual"]), path=path))
        if self.f["history_days"]:
            # the two fields that moved most: a second value of the same field adds nothing
            seen: dict[str, Mapping[str, Any]] = {}
            for x in self.f["changes"]:
                seen.setdefault(x["field"], x)
            out += [self._shift(x) for x in list(seen.values())[: 1 if out else 2]]
        if m.get("requests") and self.decision != VOLUME_ALERT and self.f["window_minutes"]:
            n = m.get("clients", 0)
            clients = self.say("group_client") if n == 1 else self.say("group_clients", n=self.n(n)) if n else ""
            out.append(self.say(
                "group" if m.get("pct_4xx") else "group_ok", n=self.n(m["requests"]), minutes=self.f["window_minutes"], clients=clients,
                pct=self.pct(m.get("pct_4xx", 0)),
            ))  # fmt: skip
        return " ".join(out) or self.headline() + "."

    # is it an attack?

    def evidence(self) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        m, f = self.m, self.f

        def add(side: str, weight: str, key: str, **values: Any) -> None:
            out.append({"point": self.say(key, **values), "weight": weight, "side": side})

        if self.decision == NOT_ANALYZED:
            return out
        v = f.get("volume")
        if v:
            times = number(v["times_the_usual"], self.lang, 1)
            add("for", "strong" if v.get("sensitive_path") else "weak", "for_volume", times=times)
        if self.decision != VOLUME_ALERT:
            if "probing" in self.signals:
                add("for", "strong", "for_probing", pct=self.pct(m["pct_probing"]))
            if "sensitive_path" in self.signals:
                add("for", "strong" if "errors" in self.signals else "moderate", "for_door", path=m["sensitive_path"])
            if "errors" in self.signals and "probing" not in self.signals:
                add("for", "strong" if m["pct_4xx"] >= 60 else "moderate", "for_errors", pct=self.pct(m["pct_4xx"]))
            if "many_paths" in self.signals:
                add("for", "weak", "for_paths", paths=self.n(m["distinct_paths"]), n=self.n(m["requests"]))
            if "no_static_assets" in self.signals:
                add(
                    "for",
                    "weak",
                    "for_no_static" if m["pct_static"] else "for_no_static_at_all",
                    pct=self.pct(m["pct_static"]),
                )
        if n := f.get("similar_on_other_services"):
            add("for", "moderate", "for_elsewhere_one" if n == 1 else "for_elsewhere", n=n)
        if m.get("pct_5xx", 0) >= 5:
            add("for", "moderate", "for_5xx", pct=self.pct(m["pct_5xx"]))
        supporting = out[:3]
        out.clear()
        if self.decision == VOLUME_ALERT:
            if not (v and v.get("sensitive_path")):
                add("against", "moderate", "against_volume")
        else:
            if f["deployment_window"]:
                add("against", "strong", "against_deployment")
            if m.get("clients", 0) >= 50 and m.get("top_client_pct", 100) <= 10:
                add(
                    "against",
                    "moderate",
                    "against_spread",
                    clients=self.n(m["clients"]),
                    pct=self.pct(m["top_client_pct"]),
                )
            if m.get("pct_static", 0) >= 10:
                add("against", "moderate", "against_static", pct=self.pct(m["pct_static"]))
            if "errors" not in self.signals and "pct_4xx" in m:
                add("against", "weak", "against_ok" if m["pct_4xx"] else "against_all_ok", pct=self.pct(m["pct_4xx"]))
        if f["known_actor_present"]:
            add("against", "moderate", "against_known")
        if (net := f.get("network")) and net["shared_egress"]:
            add("against", "strong", "against_shared_egress", network=net["name"])
        if self.decision != VOLUME_ALERT and 0 < m.get("share_pct", 100) < 10:
            add("against", "weak", "against_small", pct=self.pct(m["share_pct"]))
        return (supporting + out)[:4]

    def innocent(self) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        m, f = self.m, self.f

        def add(likelihood: str, why: str, key: str, **values: Any) -> None:
            text = self.say(why, **{k: v for k, v in values.items() if k == "network"})
            out.append({"hypothesis": text, "likelihood": likelihood, "assessment": self.say(key, **values)})

        if self.decision == NOT_ANALYZED:
            return out
        if self.decision == VOLUME_ALERT:
            add("possible", "why_campaign", "campaign_volume")
            return out
        reasons, fields = set(f.get("no_rule_reason", ())), {x["field"] for x in f["changes"]}
        if f["deployment_window"]:
            add("likely", "why_release", "release_deploying")
        if "shared_network" in reasons:
            add("likely", "why_office", "office_likely")
        crawler = next(
            (x for x in f["changes"] if x["value"].startswith("AS") and network_of(int(x["value"][2:]))[1]), None
        )
        if crawler:
            add("possible", "why_crawler", "crawler", network=crawler["network_name"])
        if not f["deployment_window"] and fields & {ROLES_OF_FIELD["ja4"], ROLES_OF_FIELD["ua"]}:
            if "probing" in self.signals:
                add("unlikely", "why_release", "release_probing", pct=self.pct(m["pct_probing"]))
            elif "errors" not in self.signals and m.get("clients", 0) >= 50:
                add("possible", "why_release", "release_fits")
            else:
                add("possible", "why_release", "release_possible")
        if 0 < m.get("clients", 0) <= 5:
            add("possible", "why_scan", "scan")
        if len(out) < 2:
            if "errors" in self.signals:
                add("unlikely", "why_campaign", "campaign_errors", pct=self.pct(m["pct_4xx"]))
            else:
                add("possible", "why_campaign", "campaign_possible")
        return out[:3]

    # the rule

    def rationale(self) -> str:
        r = self.rule
        mine = {(c["field"], c["value"]) for c in r["conditions"]}
        key = ("rule_many" if len(mine) > 1 else "rule_one") + ("_failures" if r.get("coverage_is_of_failures") else "")
        out = [self.say(key, who=self.who(r["conditions"], many=True), coverage=self.pct(r["coverage_pct"]))]
        for x in r["alternatives"]:
            narrower = {(c["field"], c["value"]) for c in x["conditions"]} < mine
            if narrower and x["discarded_because"] == "too_much_collateral":
                out.append(
                    self.say(
                        "rule_narrower", who=self.who(x["conditions"], many=True), pct=self.pct(x["collateral_pct_max"])
                    )
                )
                break
        if size := r.get("rule_set_size"):
            out.append(self.say("rule_set", n=size))
        if self.f.get("recommendation"):
            out.insert(0, self.say("rate_limit_first", n=self.n(self.m.get("clients", 0))))
        return " ".join(out)

    def impact(self) -> str:
        key = "impact" if self.rule["past_traffic_matched_pct"] else "impact_none"
        if self.rule.get("never_seen_before"):
            key = "impact_no_history"
        text = self.say(key, pct=self.pct(self.rule["collateral_pct_max"]), days=self.f["history_days"])
        out = [text]
        if net := self.f.get("network"):
            name, days = net["name"], self.f["history_days"]
            if "matched_pct" not in net:
                out.append(self.say("impact_network_unknown", network=name, days=days))
            else:
                out.append(self.say("impact_network", network=name, days=days, pct=self.pct(net["matched_pct"])))
                if net["nothing_else_sets_apart"]:
                    out.append(self.say("impact_network_only"))
            if net["shared_egress"]:
                out.append(self.say("impact_shared_egress", network=name))
        return " ".join((*out, self.say("impact_" + self.rule["action"])))

    def no_rule_note(self) -> str:
        if self.decision == NOT_ANALYZED:
            return self.say("not_analyzed")
        if self.decision == VOLUME_ALERT:
            return self.say("volume_only")
        reasons = self.f.get("no_rule_reason", ())
        order = ("deployment_in_progress", "would_touch_known_actor", "single_client_hint", "few_clients_hint", "no_identity", "crawler_network",
                 "shared_network", "rule_hits_visitors", "new_client_version", "not_confirmed_recent_days",
                 "no_history_common", "waf_cannot_express", "no_safe_combination")  # fmt: skip
        return self.say(next((x for x in order if x in reasons), "no_rule"))

    def checks(self) -> list[str]:
        if self.decision == NOT_ANALYZED:
            return [self.say("check_window")]
        m, f, out = self.m, self.f, list[str]()
        who = self.rule.get("conditions") or f["changes"][:1]
        door = m.get("sensitive_path") or (f.get("volume") or {}).get("sensitive_path")
        if self.decision == VOLUME_ALERT:
            out.append(self.say("check_campaign"))
        elif who:
            out.append(self.say("check_siem", who=self.who(who, many=True)))
        if door:
            out.append(self.say("check_door", path=door))
        if f["known_actor_present"]:
            out.append(self.say("check_known"))
        if m.get("pct_5xx", 0) >= 5:
            out.append(self.say("check_origin"))
        if self.rule.get("action") == "challenge":
            out.append(self.say("check_challenge"))
        if self.decision == VOLUME_ALERT:
            out.append(self.say("check_window"))
        elif {x["field"] for x in f["changes"]} & {ROLES_OF_FIELD["ja4"], ROLES_OF_FIELD["ua"]}:
            out.append(self.say("check_release"))
        return out[:3]

    def ignored(self) -> str:
        return self.say(
            "ignored_window" if self.decision == NOT_ANALYZED else "ignored_rule" if self.rule else "ignored"
        )


def restored(brief: dict[str, Any], labels: Labels) -> dict[str, Any]:
    """The brief with the real fingerprints in place of their labels."""

    def walk(value: Any, key: str = "") -> Any:
        if isinstance(value, dict):
            return {k: walk(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return labels.restore(value, brief["language"], short=key == "headline") if isinstance(value, str) else value

    keys = ("headline", "what_changed", "evidence", "innocent_explanations", "rule_rationale", "impact", "no_rule_note",
            "before_approving", "if_ignored")  # fmt: skip
    return brief | {k: walk(brief[k], k) for k in keys}


def engine_brief(facts: Mapping[str, Any], data: Mapping[str, Any], decision: str, language: str) -> dict[str, Any]:
    """The brief written from the figures, with the fingerprints still as labels (see ``restored``)."""
    has_rule = "rule" in facts
    action = str((facts.get("rule") or {}).get("action", ""))
    w = _Writer(
        facts,
        decision,
        str(data.get("cause") or ("volume" if "window_too_large" in codes(data) else "")),
        language,
        action,
    )
    verdict, confidence = engine_verdict(data, has_rule)
    return {
        "language": language,
        "source": {"kind": "engine", "model": "", "connection": "", "provider": ""},
        "grounded": True, "sentences_removed": 0, "fields_from_engine": [],
        "verdict": verdict, "confidence": confidence,
        "headline": w.headline(), "what_changed": w.what_changed(), "evidence": w.evidence(),
        "innocent_explanations": w.innocent(),
        "rule_rationale": w.rationale() if has_rule else None, "impact": w.impact() if has_rule else None,
        "no_rule_note": None if has_rule else w.no_rule_note(),
        "before_approving": w.checks(), "if_ignored": w.ignored(),
    }  # fmt: skip


def _changed(p: Mapping[str, Any]) -> bool:
    """Whether the person chose another rule or another effect than the ones the alert was written for."""
    choice = p["data"].get("choice") or {}
    return bool(choice.get("rule") or choice.get("effect"))


def _as_chosen(p: Mapping[str, Any]) -> Mapping[str, Any]:
    """The alert with the figures and the effect of what was chosen. What was measured only for the rule proposed
    (the history behind its bound, its network) does not describe another one and is left out."""
    if not _changed(p):
        return p
    data = dict(p["data"])
    choice = data["choice"]
    if choice.get("rule"):
        data.pop("bound", None)
        data.pop("rule_set", None)
        for key, figure in (("coverage", "coverage_pct"), ("collateral_upper", "collateral_pct_max"),
                            ("collateral", "past_traffic_matched_pct")):  # fmt: skip
            if figure in choice:
                data[key] = choice[figure] / 100
        entry: Mapping[str, Any] = next(
            (x for x in data.get("rule_options") or () if x.get("rule") == choice["rule"]), {}
        )
        data.pop("network", None)
        if entry.get("network"):
            data["network"] = entry["network"]
    if choice.get("effect"):
        data["facts"] = {**(data.get("facts") or {}), "action": choice["effect"]}
    return {**p, "data": data}


def written_by_engine(p: Mapping[str, Any], language: str) -> dict[str, Any]:
    p = _as_chosen(p)
    facts, labels = summary(p["data"], p.get("rule"))
    return restored(engine_brief(facts, p["data"], p["decision"], language), labels)


def brief_of(p: Mapping[str, Any], language: str = "en") -> dict[str, Any]:
    """The brief of a stored alert. One from a version without briefs gets it from its figures; what a model said
    then stays as ``what_changed``."""
    if p.get("brief"):
        if not _changed(p):
            return dict(p["brief"])
        # what was written before talks of the rule proposed: the engine writes it again for the one chosen
        return written_by_engine(p, language) | {k: p["brief"][k] for k in ("verdict", "confidence")}
    out, data = written_by_engine(p, language), p["data"]
    if data.get("explanation"):
        verdict = str(data.get("verdict") or "unsure")
        out |= {
            "source": {"kind": "legacy", "model": "", "connection": "", "provider": ""}, "grounded": False,
            "verdict": verdict, "confidence": "low", "what_changed": str(data["explanation"]),
        }  # fmt: skip
    return out


def brief_for(p: Mapping[str, Any], language: str, reader: str = "") -> dict[str, Any]:
    """``brief_of`` for somebody who reads ``reader``. What the engine wrote can be written again in that language
    from the same figures; what a model wrote stays in the one it was asked for, ``language``."""
    out = brief_of(p, language)
    if not reader or out["language"] == reader or out["source"]["kind"] != "engine":
        return out
    return written_by_engine(p, reader) | {k: out[k] for k in ("verdict", "confidence")}


def rule_summary(rule: Rule | None) -> str:
    """The conditions in a few words, for a row of the queue."""
    return " + ".join(SHORT_NAMES[k].format(v) for k, v in rule.conditions) if rule else ""


def lines(brief: Mapping[str, Any]) -> Iterator[str]:
    """The part of the brief that a notification carries, in order."""
    for key in ("headline", "what_changed", "rule_rationale", "impact", "no_rule_note"):
        if text := brief.get(key):
            yield text if text[-1] in ".!?…" else f"{text}."
