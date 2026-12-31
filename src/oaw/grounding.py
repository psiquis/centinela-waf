"""What a model writes is not trusted: it is cleaned, and every figure has to be in what it was given.

A sentence with a figure that is not in the input is removed whole. The check is about figures and labels, not
about reasoning: a sentence can quote the right figures and draw the wrong conclusion.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

_URL = re.compile(
    r"\b[a-z][a-z0-9+.-]*://\S+|\b(?:javascript|data|mailto):\S+|\bwww\.\S+"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app|info|biz|xyz|ru|cn|top|site|online)\b(?:/\S*)?",
    re.IGNORECASE,
)
_TAG = re.compile(r"</?[a-z!][^<>]{0,200}>", re.IGNORECASE)
_MARKUP = re.compile(r"(?:[<>](?!\s?\d)|[\[\]{}`*|#~\\])+")  # "<1%" is a figure, not markup


def clean(text: object, maximum: int) -> str:
    """One line of plain text: no addresses, markup, control or invisible characters. Cut at a whole sentence."""
    if not isinstance(text, str):
        return ""
    s = "".join(" " if c.isspace() else c for c in text[:20_000])
    s = "".join(c for c in s if unicodedata.category(c)[0] != "C")
    s = _MARKUP.sub(" ", _TAG.sub(" ", _URL.sub(" ", s)))
    s = re.sub(r"\s+([.,;:!?])", r"\1", re.sub(r"\s+", " ", s)).strip(" -–—•")
    if len(s) > maximum:
        cut = [x for x in _split(s) if x[1] <= maximum]
        s = s[: cut[-1][1]].strip() if cut else s[: s.rfind(" ", 0, maximum)] if " " in s[:maximum] else s[:maximum]
    return s if any(c.isalnum() for c in s) else ""


_SENTENCE_END = re.compile(r"[.!?…]+[\"'»”)]*(?=\s+[\"'«“(¿¡]*[A-ZÁÉÍÓÚÑ0-9])")
_ABBREVIATION = re.compile(r"(?:\b(?:e\.g|i\.e|vs|approx|aprox|etc|p\. ?ej|ej|no|núm|EE\. ?UU)\.)$", re.IGNORECASE)


def _split(text: str) -> list[tuple[int, int]]:
    """Start and end of each sentence."""
    out, start = [], 0
    for m in _SENTENCE_END.finditer(text):
        if _ABBREVIATION.search(text[start : m.end()]):
            continue
        out.append((start, m.end()))
        start = m.end()
    if text[start:].strip():
        out.append((start, len(text)))
    return out


def sentences(text: str) -> list[str]:
    return [text[a:b].strip() for a, b in _split(text)]


# --- the figures of the input --------------------------------------------------------


@dataclass
class Facts:
    """The figures and labels the model was given."""

    percentages: set[float] = field(default_factory=set)
    figures: set[float] = field(default_factory=set)
    labels: set[str] = field(default_factory=set)  # texts that may be quoted as they are, digits included
    counts: set[int] = field(default_factory=set)  # how many changes, signals, conditions and rules there are


def _leaves(value: Any, key: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(value, Mapping):
        for k, v in value.items():
            yield from _leaves(v, str(k))
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _leaves(v, key)
    else:
        yield key, value


def facts_of(data: Mapping[str, Any]) -> Facts:
    """Percentages are the figures whose key contains "pct"; they go from 0 to 100."""
    out = Facts()
    for key, x in _leaves(data):
        if isinstance(x, str):
            out.labels.add(x)
        elif isinstance(x, (int, float)) and not isinstance(x, bool):
            (out.percentages if "pct" in key else out.figures).add(float(x))
    rule = data.get("rule") or {}
    lists = (data.get("changes"), data.get("signals"), rule.get("conditions"), rule.get("alternatives"))
    out.counts = {len(x) for x in lists if x}
    return out


# --- the figures of a text -----------------------------------------------------------

# digits that are part of a name and say nothing about the traffic
_NAMES = re.compile(
    r"\b[1-5]xx\b|\bHTTPS?/[123](?:\.\d)?\b|\bh[23]\b|\bJA[34]\b|\bIPv[46]\b|\bL[347]\b|\b(?:layer|capa) [347]\b"
    r"|\b(?:HTTP|status|code|errors?|código|errores) 404\b"
    r"|\b404s?\b(?= (?:errors?|responses?|answers?|status|not found|errores|respuestas))",
    re.IGNORECASE,
)
# the only thing the number of elements of a list is good for: "the 2 conditions"
_COUNTED = re.compile(
    r"\b(\d{1,2})(?= (?:conditions?|signals?|changes?|shifts?|alternatives?|condiciones|condición|señales|señal"
    r"|cambios?|alternativas?)\b)",
    re.IGNORECASE,
)
_FINGERPRINT = re.compile(r"\b(?:fingerprint|huella)[ _-](\d+)\b", re.IGNORECASE)
_PATH = re.compile(r"(?<![\w/.])/[A-Za-z][\w.~/-]*")
_FIGURE = re.compile(
    r"(?<![\d.,])(?P<n>\d{1,3}(?:[ '\u2019]\d{3})+(?:[.,]\d+)?(?!\d)|\d+(?:[.,]\d+)*)"
    r"(?P<pct> ?(?:%|percent\b|per cent\b|por ciento\b|pct\b))?"
    r"(?P<scale> ?(?:k|mil|thousand|million|millions|millón|millones)\b)?"
    r"(?P<unit>[^\W\d_]+)?",
    re.IGNORECASE,
)
_SCALES = {"k": 1e3, "mil": 1e3, "thousand": 1e3, "million": 1e6, "millions": 1e6, "millón": 1e6, "millones": 1e6}
_UNITS = {"x", "s", "h", "d", "m", "min", "mins", "ms", "st", "nd", "rd", "th"}


def readings(text: str) -> list[tuple[float, int]]:
    """What a figure may mean, with its decimals. "1.500" is one and a half in English and 1,500 in Spanish."""
    n = re.sub(r"[ '\u2019]", "", text)
    points, commas = n.count("."), n.count(",")
    if points and commas:  # the last one is the decimal mark
        decimal = max(".", ",", key=n.rfind)
        whole, _, rest = n.rpartition(decimal)
        whole = whole.replace(".", "").replace(",", "")
        return [(float(f"{whole}.{rest}"), len(rest))]
    if points + commas == 0:
        return [(float(n), 0)]
    pieces = re.split(r"[.,]", n)
    grouped = 1 <= len(pieces[0]) <= 3 and pieces[0] != "0" and all(len(x) == 3 for x in pieces[1:])
    out = [(float("".join(pieces)), 0)] if grouped else []
    if len(pieces) == 2:
        out.append((float(".".join(pieces)), len(pieces[1])))
    return out


def _rounds_to(fact: float, value: float, decimals: int, scale: float = 1.0) -> bool:
    """Whether ``value`` is ``fact`` rounded to the precision it is written with. Nothing rounds to zero:
    "0%" of what was 0.02% is not the same thing."""
    if value == 0:
        return fact == 0
    return abs(fact - value * scale) <= 0.5 * scale * 10.0**-decimals * (1 + 1e-9) + 1e-9


def _known(facts: Facts, text: str, percent: bool, scale: float) -> bool:
    for value, decimals in readings(text):
        if percent:
            # a share may have been given from 0 to 1
            pool = [*facts.percentages, *(100 * x for x in facts.figures if 0 < x < 1)]
        else:
            pool = [*facts.figures, *facts.percentages]
            if 0 < value < 1 and scale == 1:  # "0.41 of the traffic" for 41%
                pool += [x / 100 for x in facts.percentages]
        if any(_rounds_to(x, value, decimals, scale) for x in pool):
            return True
    return False


def unknown_figure(sentence: str, facts: Facts) -> str:
    """The first figure, network, fingerprint or path of the sentence that is not in the input. "" if none is."""
    s = sentence
    for n in _FINGERPRINT.findall(s):
        if f"fingerprint_{n}" not in facts.labels:
            return f"fingerprint_{n}"
    s = _FINGERPRINT.sub(" ", s)
    for label in sorted((x for x in facts.labels if any(c.isdigit() or c == "/" for c in x)), key=len, reverse=True):
        s = re.sub(rf"(?<![\w/]){re.escape(label)}(?![A-Za-z0-9])", " ", s)
    if m := _PATH.search(s):
        return m[0]
    s = _NAMES.sub(" ", s)
    if wrong := next((m[0] for m in _COUNTED.finditer(s) if int(m[1]) not in facts.counts), ""):
        return wrong
    s = _COUNTED.sub(" ", s)
    for m in _FIGURE.finditer(s):
        before = s[m.start() - 1] if m.start() else " "
        if before.isalpha() or before == "_":  # a name with digits that nobody gave it, such as another network
            return m[0]
        if (unit := (m["unit"] or "").lower()) and unit not in _UNITS:
            return m[0]
        scale = _SCALES[m["scale"].strip().lower()] if m["scale"] else 1.0
        if _known(facts, m["n"], bool(m["pct"]), scale):
            continue
        pieces = m["n"].split(" ")  # "10 200" may have been two figures
        if len(pieces) == 1 or not all(_known(facts, x, bool(m["pct"]), 1.0) for x in pieces):
            return m[0].strip()
    return ""


def grounded(text: str, facts: Facts) -> tuple[str, int]:
    """The text without the sentences that quote something that is not in the input, and how many were removed."""
    given = sentences(text)
    good = [x for x in given if not unknown_figure(x, facts)]
    return " ".join(good), len(given) - len(good)
