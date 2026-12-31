"""What a model writes is not trusted: it is cleaned, and every figure has to be in what it was given.

A sentence with a figure that is not in the input, an address or a command is removed whole. The check is about figures and labels, not
about reasoning: a sentence can quote the right figures and draw the wrong conclusion.
"""

from __future__ import annotations

import itertools
import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

# Every expression here is linear: a repetition is never followed by something it could also have matched, or it is
# possessive. The text is cut to a few times the size of its field before any of them sees it.
MARGIN = 4  # what is read of a text, in times what its field admits: most of it may be markup
_TAG = re.compile(r"</?[a-z!][^<>]{0,200}>", re.IGNORECASE)
_MARKUP = re.compile(r"(?:[<>](?!\s?\d)|[\[\]{}`*|#~\\])+")  # "<1%" is a figure, not markup

# --- addresses and commands ----------------------------------------------------------

_NOT_ADDRESSES = {"p.ej", "ee.uu", "node.js"}
_LINK = re.compile(
    r"@|//[^\s/]|\bwww\.|\bxn--|\b(?:javascript|vbscript|data|mailto|file|tel|hxxps?):\S"
    r"|[\[({] ?(?:\.|dot|punto) ?[\])}]"  # evil[.]com
    r"|\w dot (?:com|net|org|io|co|es|dev|app|info|xyz|ru|cn|me)\b|\w punto (?:com|net|org|info)\b"
)
_PROGRAM = (
    r"(?:curl|wget|(?:ba|z|k)?sh|cmd|ncat|netcat|nc|ssh|scp|ftp|rm|dd|eval|exec|python3?|perl|ruby|php|node|npx|npm|pip3?"
    r"|apt(?:-get)?|yum|dnf|brew|docker|kubectl|git|crontab|iptables|nslookup|dig|ping|telnet|openssl|base64|oaw)"
)
_COMMAND = re.compile(
    # the ones that are nothing else
    r"\b(?:sudo|chmod|chown|powershell|pwsh|iex|certutil|mshta|regsvr32|rundll32|invoke-[a-z]+|cmd\.exe)\b"
    # a program with what looks like an argument
    rf"|\b{_PROGRAM} (?:--?[a-z]|[/~$.|\"'][^\s,.;:)]|&&)"
    r"|\b(?:npm|pip3?|apt(?:-get)?|yum|dnf|brew|docker|kubectl|git|oaw)"
    r" (?:install|run|exec|clone|pull|push|apply|delete|start|stop|restart|approve|users|tenants)\b"
    # being told to run one. "curl/" is how the traffic of a tool is named, not an order
    r"|\b(?:run|runs|running|execute|type|paste|launch|ejecute|ejecuta|ejecutar|lance|lanza|lanzar|escriba|pegue)"
    rf" (?:(?:the|this|a|el|la|este|un|command|comando|script|orden) ){{0,3}}[`\"'“«]?{_PROGRAM}\b(?!/)"
    rf"|\| ?{_PROGRAM}\b|&& ?[a-z]|\$\(|; ?rm "
)


def _names_an_address(text: str) -> bool:
    """Whether there is something like ``label.label`` with letters at the end, in any alphabet."""
    kept = "".join(c if c.isalnum() or c in "._-" or unicodedata.category(c)[0] == "M" else " " for c in text)
    for word in kept.split():
        labels = word.strip("._-").split(".")
        if len(labels) < 2 or ".".join(labels) in _NOT_ADDRESSES:
            continue
        for before, x in itertools.pairwise(labels):
            if before and len(x) >= 2 and all(c.isalpha() or unicodedata.category(c)[0] == "M" for c in x):
                return True
    return False


def unsafe(sentence: str) -> bool:
    """Whether it takes the reader somewhere or tells them to run something: a link, a name of a site, an e-mail
    address or a command. It is a list of shapes, not an understanding of the text: see SECURITY.md."""
    # as a browser would read it: full-width letters and the dots of other scripts are the usual ones
    s = unicodedata.normalize("NFKC", sentence).replace("\u3002", ".").lower()
    return bool(_LINK.search(s) or _COMMAND.search(s)) or _names_an_address(s)


def _given_as_they_are(labels: Iterable[str]) -> list[re.Pattern[str]]:
    """The labels of the input that look like an address, such as the path /wp-login.php: those may be quoted."""
    given = {y for x in labels if len(x) <= 200 and unsafe(x) for y in (x, x.lstrip("/")) if y}
    return [
        re.compile(rf"(?<![\w/.@:-]){re.escape(x)}(?![\w/@:-]|\.\w)", re.IGNORECASE)
        for x in sorted(given, key=len, reverse=True)
    ]


def _without_unsafe(text: str, given: Iterable[re.Pattern[str]]) -> tuple[str, int]:
    every = sentences(text)
    good = []
    for x in every:
        rest = x
        for label in given:
            rest = label.sub(" ", rest)
        if not unsafe(rest):
            good.append(x)
    return " ".join(good), len(every) - len(good)


def cleaned(text: object, maximum: int, labels: Iterable[str] = ()) -> tuple[str, int]:
    """One line of plain text, and how many sentences were removed whole because they had an address or a command.

    No markup, control or invisible characters. Cut at a whole sentence. ``labels``: what may be quoted as it is.
    """
    if not isinstance(text, str):
        return "", 0
    s = text[: MARGIN * maximum]
    if len(text) > len(s) and any(c.isspace() for c in s):  # without the word that was cut halfway
        s = s.rstrip() if s[-1].isspace() else s[: -len(s.split()[-1])] if s.split() else ""
    s = "".join(" " if c.isspace() else c for c in s)
    s = " ".join("".join(c for c in s if unicodedata.category(c)[0] != "C").split())
    given = _given_as_they_are(labels)
    s, removed = _without_unsafe(s, given)  # before the markup goes: it may be what gives them away
    s = " ".join(_MARKUP.sub(" ", _TAG.sub(" ", s)).split())
    s = re.sub(r" ([.,;:!?])", r"\1", s).strip(" -–—•")
    if len(s) > maximum:
        cut = [x for x in _split(s) if x[1] <= maximum]
        s = s[: cut[-1][1]].strip() if cut else s[: s.rfind(" ", 0, maximum)] if " " in s[:maximum] else s[:maximum]
    s, more = _without_unsafe(s, given)  # and after: taking the markup away may have put one together
    return s if any(c.isalnum() for c in s) else "", removed + more


def clean(text: object, maximum: int) -> str:
    return cleaned(text, maximum)[0]


_SENTENCE_END = re.compile(r"(?<![.!?…])[.!?…]++[\"'»”)]*+(?=\s++[\"'«“(¿¡]*+[A-ZÁÉÍÓÚÑ0-9])")
_ABBREVIATION = re.compile(r"(?:\b(?:e\.g|i\.e|vs|approx|aprox|etc|p\. ?ej|ej|no|núm|EE\. ?UU)\.)$", re.IGNORECASE)


def _split(text: str) -> list[tuple[int, int]]:
    """Start and end of each sentence."""
    out, start = [], 0
    for m in _SENTENCE_END.finditer(text):
        if _ABBREVIATION.search(text, max(start, m.end() - 12), m.end()):  # the longest one is shorter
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
# an IPv6 address may have no digit at all: dead:beef::cafe
_IPV6 = re.compile(r"(?<![\w:])(?=[0-9a-f]*+:[0-9a-f]*+:)[0-9a-f:]{4,}+(?!\w)", re.IGNORECASE)
# hosting networks a model may accuse by name. The ones that also sell a WAF or run a crawler are left out: a text may
# speak of them without saying that the traffic comes from there
_NETWORK_NAME = re.compile(
    r"\b(?:digital ?ocean|hetzner|ovh(?:cloud)?|linode|vultr|(?:oracle|alibaba|tencent) cloud|tor(?= (?:exit|nodes?|network)\b))\b",
    re.IGNORECASE,
)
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
    if m := _PATH.search(s) or _IPV6.search(s):
        return m[0]
    known = " ".join(facts.labels).lower()
    if wrong := next((m[0] for m in _NETWORK_NAME.finditer(s) if m[0].lower() not in known), ""):
        return wrong
    if wrong := next((c for c in s if unicodedata.category(c) in ("No", "Nl")), ""):  # "½", "Ⅻ"
        return wrong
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
