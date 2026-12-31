"""What describes a WAF. One module per product, next to this one, fills it in; see ``docs/adding-a-waf.md``."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from oaw.errors import ConfigError
from oaw.messages import Message, msg


@dataclass
class CompiledRule:
    waf: str
    body: str
    action: str
    warnings: Sequence[str] = field(default_factory=list)
    expression: str = ""  # the part of ``body`` a console takes on its own, when it is not the whole of it


@dataclass(frozen=True)
class Action:
    """What the rule does with the requests that match, as the product calls it."""

    name: str
    effect: str  # code of the message that says what it means for a visitor
    visible: bool = False  # whoever visits the website notices it: it needs permission and two people
    blocks: bool = False  # it cuts requests off: it needs its own permission


@dataclass(frozen=True)
class TargetField:
    """One of the names an analyst needs to find where the rule goes."""

    key: str
    label: str  # English, for the command line and the notifications
    pattern: str = ""
    choices: tuple[str, ...] = ()
    optional: bool = False  # never reported as missing, and shown only when it is filled in


def _same(name: str) -> str:
    return name


# rule as a dictionary, name of the rule, options (plus "start" and, if known, "target"), end
Compile = Callable[[Mapping[str, Any], str, Mapping[str, Any], datetime], CompiledRule]


@dataclass(frozen=True)
class WAF:
    """Everything that changes from one WAF to another, except creating rules in it (see ``oaw.appliers``).

    The texts are messages whose code carries the identifier: ``waf_where_<id>`` and ``deploy_path_<id>``.
    """

    id: str
    name: str
    compile_rule: Compile
    conditions: tuple[str, ...]  # those it expresses with the same meaning with which they were tested
    actions: tuple[Action, ...]  # the first, with the lowest impact, is the default
    target: tuple[TargetField, ...]
    options: tuple[str, ...] = ()  # keys accepted in "waf_options"; "action" lets the service choose among actions
    template: str = "normalized"  # log format suggested by default (``sources.FIELD_TEMPLATES``)
    priority: tuple[int, int] = (0, 0)  # range of the "priority" option
    end_in_rule: bool = False  # the compiled rule carries its end date
    by_hand: str = "deploy_how_manual"  # code of the message that says who creates it when OAW does not
    rule_name: Callable[[str], str] = _same  # "oaw-<alert>" as it appears in the compiled rule
    one_of: Mapping[str, tuple[str, ...]] = field(default_factory=dict)  # name of a need: optional fields that meet it
    labels: Mapping[str, str] = field(default_factory=dict)  # English names of what is shown and is not a field
    # checks between fields that are valid on their own; raises what ``bad_target`` returns
    check_target: Callable[[Mapping[str, str]], None] | None = None
    # (condition, value) -> False for a value of a condition in ``conditions`` that the product does not express
    value_filter: Callable[[str, str | int], bool] | None = None
    # last word on the fields to show and the missing ones: (zone of the service, fields, missing)
    complete_target: Callable[[str, list[dict[str, str]], list[str]], tuple[list[dict[str, str]], list[str]]] | None = (
        None
    )

    @property
    def where(self) -> Message:
        """Where the rule is placed, or where its token comes from."""
        return msg(f"waf_where_{self.id}")

    @property
    def order(self) -> Message:
        """Where among the other rules it goes: each product orders them its own way."""
        return msg(f"deploy_order_{self.id}")

    @property
    def path(self) -> Message:
        """The way to the place in the console of the product. Guidance."""
        return msg(f"deploy_path_{self.id}")

    def accepts(self, condition: str, value: str | int) -> bool:
        """Whether that value of one of ``conditions`` can be written with the same meaning."""
        return self.value_filter is None or self.value_filter(condition, value)

    def action(self, name: str) -> Action | None:
        return next((a for a in self.actions if a.name == name), None)


def bad_target(public: str) -> ConfigError:
    return ConfigError(f"target: {public}", public=public)


def json_body(x: Any) -> str:
    return json.dumps(x, indent=2, ensure_ascii=False)


def iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
