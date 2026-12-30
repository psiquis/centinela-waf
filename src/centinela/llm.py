"""The LLM explains the alert and can veto the rule. It does not write it or decide that it is safe.

It only receives numbers and labels from closed lists. The texts the client controls
(full path, User-Agent) never reach the model.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from centinela.engine import Result
from centinela.errors import ConfigError, ExternalServiceError
from centinela.http import Client
from centinela.messages import msg

VERDICTS = ("attack", "benign", "unsure")
SCHEMA = {
    "type": "object",
    "properties": {"verdict": {"type": "string", "enum": list(VERDICTS)}, "explanation": {"type": "string"}},
    "required": ["verdict", "explanation"],
    "additionalProperties": False,
}
INSTRUCTIONS = (
    "You are a SOC analyst. You receive the numeric summary of a window of web traffic compared with the previous "
    "days. Explain in two or three sentences, in English, what has changed and why it does or does not look like an "
    "attack, quoting only figures from the summary. A change in volume alone is not an attack: it may be a marketing "
    'campaign or a new version of an application. Answer only with JSON: {"verdict":"attack|benign|unsure","explanation":"..."}'
)


PROSECUTION = (
    "You are the analyst who argues that this web traffic is an attack. You receive a numeric summary compared with "
    "the previous days. Give the two or three strongest arguments, in English, quoting only figures from the summary. "
    'If the figures do not support it, say so. Answer only with JSON: {"verdict":"attack|benign|unsure","explanation":"..."}'
)
DEFENCE = (
    "You are the analyst who argues that this web traffic is legitimate. You receive a numeric summary compared with "
    "the previous days. Look for the most likely innocent explanation (campaign, new version of an app, search "
    "engine, supplier, monitoring), in English, quoting only figures from the summary. If the figures do not support "
    'it, say so. Answer only with JSON: {"verdict":"attack|benign|unsure","explanation":"..."}'
)
JUDGE = (
    "You are the head of a SOC. You receive the numeric summary of a window of web traffic and two opposing opinions "
    "from your analysts. The opinions are arguments, not facts: check every figure against the summary. Decide and "
    "explain in two or three sentences, in English, what happened and which argument weighs more. A change in volume "
    'alone is not an attack. Answer only with JSON: {"verdict":"attack|benign|unsure","explanation":"..."}'
)


@dataclass(frozen=True)
class Opinion:
    verdict: str
    explanation: str
    debate: tuple[tuple[str, str], ...] = ()  # who says it and what they say


def summary(res: Result) -> dict[str, Any]:
    """The only thing the model sees."""
    changes, fingerprints = [], 0
    for s in res.shifts[:8]:
        value = s.value
        if s.field == "ja4":
            fingerprints += 1
            value = f"fingerprint_{fingerprints}"
        changes.append({
            "field": s.field, "value": value,
            "before_pct": round(100 * s.before, 2), "now_pct": round(100 * s.now, 1)})  # fmt: skip
    return {"changes": changes, "signals": [k for k, v in res.signals.items() if v], "measurements": res.measurements}


def parse_opinion(text: str) -> Opinion:
    """Validates the answer. What a model returns cannot be trusted either."""
    ini, end = text.find("{"), text.rfind("}")
    try:
        data = json.loads(text[ini : end + 1])
        verdict, explanation = data["verdict"], data["explanation"]
    except (ValueError, KeyError, TypeError) as e:
        raise ExternalServiceError(msg("llm_no_json")) from e
    if verdict not in VERDICTS or not isinstance(explanation, str) or not explanation.strip():
        raise ExternalServiceError(msg("llm_bad_verdict"))
    cleaned = re.sub(r"https?://\S+", "", explanation)
    cleaned = re.sub(r"[\x00-\x1f\x7f<>\[\]`*_|]+", " ", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > 700:  # cut at a whole sentence, not in the middle of a word
        cutoff = cleaned.rfind(". ", 0, 700)
        cleaned = cleaned[: cutoff + 1] if cutoff > 0 else cleaned[:700]
    return Opinion(verdict, cleaned)


URLS = {"ollama": "http://127.0.0.1:11434", "anthropic": "https://api.anthropic.com", "openai": ""}


class Model:
    """A connection with a model, either local or through an API."""

    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str]):
        self.kind, self.model = str(cfg.get("type", "")), str(cfg.get("model", ""))
        if self.kind not in URLS:
            raise ConfigError(f"unknown LLM: {self.kind}. Options: {', '.join(URLS)}")
        url = cfg.get("url") or URLS[self.kind]
        if not url:
            raise ConfigError("an openai LLM needs url")
        self.effort = str(cfg.get("effort", ""))
        if self.effort not in ("", "low", "medium", "high"):
            raise ConfigError("llm.effort: options: low, medium, high")
        hdr: dict[str, str] = {}
        if cfg.get("secret_env"):
            key = env.get(str(cfg["secret_env"]), "")
            if not key:
                raise ConfigError(f"environment variable {cfg['secret_env']} is not set")
            hdr = {"x-api-key": key} if self.kind == "anthropic" else {"Authorization": f"Bearer {key}"}
        elif self.kind == "anthropic":
            raise ConfigError("an anthropic LLM needs secret_env")
        if self.kind == "anthropic":
            hdr["anthropic-version"] = "2023-06-01"
        self.http = Client(
            str(url), hdr, ca=cfg.get("ca"), allow_http=bool(cfg.get("allow_http")),
            wait=float(cfg.get("wait", 180)), attempts=2,
        )  # fmt: skip

    def available(self) -> list[str]:
        """Models the server offers. With Ollama they are the ones you have downloaded."""
        try:
            if self.kind == "ollama":
                return sorted(str(m["name"]) for m in self.http.json("GET", "/api/tags")["models"])
            path = "/v1/models?limit=100" if self.kind == "anthropic" else "/models"
            return [str(m["id"]) for m in self.http.json("GET", path)["data"]]
        except (KeyError, TypeError) as e:
            raise ExternalServiceError(msg("llm_bad_server_response")) from e

    def ask_prompt(self, role_name: str, entry: str) -> Opinion:
        try:
            if self.kind == "ollama":
                r = self.http.json("POST", "/api/chat", {
                    "model": self.model, "stream": False, "think": False, "format": SCHEMA,
                    "options": {"temperature": 0, "num_predict": 500},
                    "messages": [{"role": "system", "content": role_name}, {"role": "user", "content": entry}],
                })  # fmt: skip
                text = r["message"]["content"]
            elif self.kind == "anthropic":
                output: dict[str, Any] = {"format": {"type": "json_schema", "schema": SCHEMA}}
                if self.effort:
                    output["effort"] = self.effort
                r = self.http.json("POST", "/v1/messages", {
                    "model": self.model, "max_tokens": 8_000, "system": role_name, "output_config": output,
                    "messages": [{"role": "user", "content": entry}],
                })  # fmt: skip
                if r.get("stop_reason") in ("refusal", "max_tokens"):
                    raise ExternalServiceError(msg("llm_incomplete", reason=r["stop_reason"]))
                text = "".join(b.get("text", "") for b in r["content"] if b.get("type") == "text")
            else:
                r = self.http.json("POST", "/chat/completions", {
                    "model": self.model, "response_format": {"type": "json_object"},
                    "messages": [{"role": "system", "content": role_name}, {"role": "user", "content": entry}],
                })  # fmt: skip
                text = r["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise ExternalServiceError(msg("llm_bad_response")) from e
        return parse_opinion(str(text))


class LLM:
    """A model that gives its opinion or, with ``debate``, two opposing analysts and a judge who decides.

    The judge can be another model: for instance, Qwen debates locally and Claude decides.
    """

    def __init__(self, cfg: Mapping[str, Any], env: Mapping[str, str]):
        self.analyst = Model(cfg, env)
        self.judge = Model(cfg["judge"], env) if cfg.get("judge") else self.analyst
        self.debate = bool(cfg.get("debate"))
        if not self.analyst.model or not self.judge.model:
            raise ConfigError("the LLM has no model configured")

    def give_opinion(self, res: Result) -> Opinion:
        return self.opinion_from_summary(summary(res))

    def opinion_from_summary(self, data: Mapping[str, Any]) -> Opinion:
        entry = json.dumps(data, ensure_ascii=False)
        if not self.debate:
            return self.judge.ask_prompt(INSTRUCTIONS, entry)
        a, b = self.analyst.ask_prompt(PROSECUTION, entry), self.analyst.ask_prompt(DEFENCE, entry)
        case = {"summary": data, "analyst_1": a.explanation, "analyst_2": b.explanation}
        failure = self.judge.ask_prompt(JUDGE, json.dumps(case, ensure_ascii=False))
        discussion = (("debate_attack", a.explanation), ("debate_legitimate", b.explanation))
        return Opinion(failure.verdict, failure.explanation, discussion)
