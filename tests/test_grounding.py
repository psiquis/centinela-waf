"""Every figure a model quotes has to be in what it was given."""

from __future__ import annotations

import pytest

from oaw.grounding import clean, facts_of, grounded, readings, sentences, unknown_figure

GIVEN = {
    "changes": [
        {"field": "network", "value": "AS64505", "network_name": "Example", "before_pct": 0.1, "now_pct": 41.7},
        {"field": "client fingerprint", "value": "fingerprint_1", "before_pct": 0.0, "now_pct": 12.5},
    ],
    "signals": ["many 4xx errors", "it insists on a sensitive path"],
    "measurements": {"requests": 1240, "clients": 5, "pct_4xx": 88.0, "sensitive_path": "/api/v2/login"},
    "volume": {"now": 1_250_000, "times_the_usual": 4.2},
    "rule": {"conditions": [{"value": "AS64505"}], "collateral_pct_max": 0.019, "expiry_hours": 24},
    "history_days": 7, "ratio": 0.62, "known_actor_present": True,
}  # fmt: skip
FACTS = facts_of(GIVEN)


@pytest.mark.parametrize("text", [
    "It went from 0.1% to 41.7%", "It is now 42%", "It is now 41.7 percent", "el 41,7 % del tráfico", "el 42 por ciento",
    "0.42 of the traffic", "1240 requests", "1,240 requests", "1.240 peticiones", "1 240 requests", "1.2k requests",
    "1,2 mil peticiones", "1.25 million requests", "1.250.000 peticiones", "1,250,000 requests", "88% (of 1,240).",
    "0.02% of past traffic", "0.019%", "0,019 %", "13% or 12.5%", "from 0.1 to 41.7%", "62% of them", "4.2x the usual",
    "4,2 veces", "7 days and 24h", "the 2 signals", "las 2 señales", "The first one",
    # digits that belong to a name
    "AS64505 insists", "fingerprint_1 is new", "la huella 1 es nueva", "a POST to /api/v2/login", "JA4 over HTTP/2",
    "4xx errors, not 5xx", "HTTP 404", "404 errors", "IPv6", "a layer 7 attack", "and/or",
])  # fmt: skip
def test_figures_of_the_input_pass(text: str) -> None:
    assert unknown_figure(text, FACTS) == ""


@pytest.mark.parametrize("text", [
    "It is now 41%", "It is now 41.6%", "It is now 43%", "1,250 requests", "1.3k requests", "1.4 million requests",
    "88 addresses are 1240%", "5% of the traffic", "0.01%", "30 days", "2 days", "the 3 signals",
    "3 addresses", "8.2x the usual", "404 requests",
    "AS64506 insists", "fingerprint_2 is new", "la huella 3", "a POST to /wp-login", "technique T1595", "a base64 blob",
    "CVE-2024-1234", "48h", "in 2026",
])  # fmt: skip
def test_figures_and_names_from_nowhere_do_not(text: str) -> None:
    assert unknown_figure(text, FACTS)


def test_nothing_is_rounded_to_zero() -> None:
    assert unknown_figure("0% of past traffic", facts_of({"collateral_pct_max": 0.019}))
    assert not unknown_figure("0% of past traffic", facts_of({"collateral_pct_max": 0.0}))


def test_shares_given_from_zero_to_one_and_thousands() -> None:
    facts = facts_of({"share": 0.413, "n": 1500})
    for text in ("41.3%", "41%", "0.41", "0,413", "1.500", "1,500", "1500", "1.5k"):
        assert not unknown_figure(text, facts), text
    for text in ("42%", "0.42", "15%", "1.501"):
        assert unknown_figure(text, facts), text
    assert readings("1.500") == [(1500.0, 0), (1.5, 3)] and readings("0.125") == [(0.125, 3)]
    assert readings("1.234,5") == readings("1,234.5") == [(1234.5, 1)] and readings("1.234.567") == [(1234567.0, 0)]


def test_a_sentence_with_one_invented_figure_goes_whole() -> None:
    text = (
        "The group made 1,240 requests. Of them, 88% failed and 300 came from Asia. Before it was 0.1% vs. 41.7% now."
    )
    assert grounded(text, FACTS) == ("The group made 1,240 requests. Before it was 0.1% vs. 41.7% now.", 1)
    assert grounded("Only 99% is certain.", FACTS) == ("", 1)
    assert grounded("No figures here.", FACTS) == ("No figures here.", 0)


def test_sentences() -> None:
    assert sentences("It is 4.2% now. ¿Es un ataque? E.g. this one, etc. and so on! Yes") == [
        "It is 4.2% now.", "¿Es un ataque?", "E.g. this one, etc. and so on!", "Yes",
    ]  # fmt: skip


def test_what_a_model_writes_is_cleaned() -> None:
    dirty = (
        "**See** <img src=x onerror=alert(1)> it. Look [here](https://evil.example/x) or www.evil.example, evil-site.com/a. "
        "Open javascript:alert(1). A\x00\x1b[31m\u202e {{7*7}} `word`. Do `rm -rf`. It is\nnow <1%"
    )
    out = clean(dirty, 500)
    assert not any(
        x in out for x in ("<img", "http", "evil", "javascript", "\x00", "\x1b", "\u202e", "`", "*", "{", "\n")
    )
    assert "See" in out and out.endswith("now <1%")
    assert clean(None, 10) == clean(["x"], 10) == clean("*** --- ", 10) == ""
    long_one = clean("One sentence with 1.5 things. " * 100, 700)
    assert len(long_one) <= 700 and long_one.endswith("things.")
    assert clean("word " * 100, 23) == "word word word word"
    assert len(clean("x" * 500, 100)) == 100
