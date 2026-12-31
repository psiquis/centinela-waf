"""The connections with language models: one shape per provider, the same question for all of them.

What is asked, and what is done with the answer, is in ``review``. Here there is only how each API is called.
Every provider was written from its official documentation (address and date next to it). Only Ollama has ever
been run for real: see ``docs/models.md``.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from oaw.errors import ConfigError, ExternalServiceError
from oaw.http import Client, Network
from oaw.messages import Message, msg

MAX_TOKENS = 8_000  # of the hosted models: some spend part of it reasoning before they answer
LOCAL_TOKENS, LOCAL_CONTEXT = 2_000, 16_384  # the default context of Ollama would cut the instructions
MAX_ANSWER = 64 * 2**10  # characters: the longest brief is a tenth of that, and a model may get stuck repeating itself
MAX_BODY = 16 * 2**20  # bytes of any response of a provider, the list of models included
MAX_MODELS, MAX_MODEL_NAME = 2_000, 200
EFFORTS = ("", "low", "medium", "high")
PING = 'Answer only with this JSON: {"ok": true}'
PING_SCHEMA = {
    "type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"], "additionalProperties": False,
}  # fmt: skip


@dataclass(frozen=True)
class Question:
    """What a model is asked. ``schema`` only uses keywords every provider accepts: lengths are checked here."""

    system: str
    user: str
    schema: Mapping[str, Any]
    name: str = "answer"


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    url: str  # by default; empty if it has to be given
    list_path: str
    request: Callable[[str, Question, str], tuple[str, dict[str, Any]]]  # (model, question, effort) -> path and body
    answer: Callable[[Mapping[str, Any]], str]
    needs_secret: bool = True
    hosted: bool = True  # figures leave the installation
    strict: bool = True  # the provider enforces the schema; otherwise it goes in the prompt
    list_key: str = "data"
    list_id: str = "id"
    plain: Callable[[str, Question, str], tuple[str, dict[str, Any]]] | None = None  # for a model without that format
    key_path: str = ""  # where the key is checked, if the list of models is answered without one

    def headers(self, key: str) -> dict[str, str]:
        out = {"Authorization": f"Bearer {key}"} if key else {}
        if self.id == "anthropic":
            out = {"x-api-key": key, "anthropic-version": "2026-10-21"}
        return out


def _incomplete(reason: object) -> ExternalServiceError:
    known = str(reason) if str(reason).replace("_", "").isalpha() and len(str(reason)) < 40 else "?"
    return ExternalServiceError(msg("llm_incomplete", reason=known))


def _with_schema(q: Question) -> str:
    """For whoever does not enforce the schema. DeepSeek also requires the word JSON in the prompt."""
    return f"{q.system}\n\nAnswer only with one JSON object that follows this JSON schema:\n{json.dumps(q.schema)}"


def _messages(system: str, user: str) -> list[dict[str, str]]:
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


# --- Anthropic: Messages API ---------------------------------------------------------
# https://platform.claude.com/docs/en/build-with-claude/structured-outputs (and /schema-rules, /troubleshooting)
# https://platform.claude.com/docs/en/api/models/list, .../api/versioning, .../api/migration-2026-10-21
# read 2026-12-31. Version 2026-10-21 answers 400 to temperature, top_p and top_k: none is sent. The schema
# admits no maxItems. Only "end_turn" carries a whole answer.


def _anthropic(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    output: dict[str, Any] = {"format": {"type": "json_schema", "schema": q.schema}}
    if effort:
        output["effort"] = effort
    return "/v1/messages", {
        "model": model, "max_tokens": MAX_TOKENS, "system": q.system, "output_config": output,
        "messages": [{"role": "user", "content": q.user}],
    }  # fmt: skip


def _anthropic_answer(r: Mapping[str, Any]) -> str:
    reason = r.get("stop_reason") or "end_turn"
    if reason != "end_turn":
        raise _incomplete(reason)
    return "".join(b.get("text", "") for b in r["content"] if b.get("type") == "text")


# --- OpenAI: Chat Completions --------------------------------------------------------
# https://developers.openai.com/api/docs/guides/structured-outputs
# https://developers.openai.com/api/reference/python/resources/chat/subresources/completions/methods/create
# https://developers.openai.com/api/reference/resources/models/methods/list/
# read 2026-12-31. No temperature is sent: the page does not say which reasoning models accept one.


def _openai(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    body: dict[str, Any] = {
        "model": model, "max_completion_tokens": MAX_TOKENS, "messages": _messages(q.system, q.user),
        "response_format": {"type": "json_schema", "json_schema": {"name": q.name, "strict": True, "schema": q.schema}},
    }  # fmt: skip
    if effort:
        body["reasoning_effort"] = effort
    return "/chat/completions", body


def _chat_answer(r: Mapping[str, Any]) -> str:
    choice = r["choices"][0]
    if choice["message"].get("refusal"):
        raise _incomplete("refusal")
    if (reason := choice.get("finish_reason") or "stop") != "stop":
        raise _incomplete(reason)
    return str(choice["message"]["content"] or "")


# --- xAI: Responses API --------------------------------------------------------------
# https://docs.grok.com/developers/model-capabilities/text/structured-outputs
# https://docs.grok.com/developers/rest-api-reference/inference (and /responses, /models)
# read 2026-12-31 (docs.x.ai redirects there). The base address in those pages is api.grok.com, no longer api.x.ai,
# and Chat Completions is described there as deprecated. ``store`` is true by default and keeps the answer 30 days.


def _xai(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    return "/responses", {
        "model": model, "store": False, "temperature": 0, "input": _messages(q.system, q.user),
        "text": {"format": {"type": "json_schema", "name": q.name, "schema": q.schema}},
    }  # fmt: skip


def _responses_answer(r: Mapping[str, Any]) -> str:
    if (status := r.get("status") or "completed") != "completed":
        raise _incomplete(status)
    texts = [c for x in r["output"] if x.get("type") == "message" for c in x["content"]]
    if any(c.get("type") == "refusal" for c in texts):
        raise _incomplete("refusal")
    return "".join(c.get("text", "") for c in texts if c.get("type") == "output_text")


# --- DeepSeek: Chat Completions, JSON mode only --------------------------------------
# https://api-docs.deepseek.com/guides/json_mode, https://api-docs.deepseek.com/api/create-chat-completion
# https://api-docs.deepseek.com/api/list-models, read 2026-12-31. The content may come back blank: it counts as
# invalid JSON and is asked for again. Temperature only has effect without the thinking mode.


def _deepseek(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    return "/chat/completions", {
        "model": model, "max_tokens": MAX_TOKENS, "temperature": 0, "thinking": {"type": "disabled"},
        "response_format": {"type": "json_object"}, "messages": _messages(_with_schema(q), q.user),
    }  # fmt: skip


# --- any server that imitates Chat Completions ---------------------------------------
# there is no single document: only what OpenAI describes as the older JSON mode, plus the schema in the prompt. To a
# server that refuses JSON mode the same is asked without it.


def _compatible(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    return "/chat/completions", {
        "model": model, "temperature": 0, "response_format": {"type": "json_object"},
        "messages": _messages(_with_schema(q), q.user),
    }  # fmt: skip


def _compatible_plain(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    return "/chat/completions", {"model": model, "messages": _messages(_with_schema(q), q.user)}


# --- OpenRouter: Chat Completions ----------------------------------------------------
# https://openrouter.ai/docs/api-reference/overview, https://openrouter.ai/docs/features/structured-outputs
# https://openrouter.ai/docs/features/provider-routing, https://openrouter.ai/docs/api-reference/errors
# https://openrouter.ai/docs/api/api-reference/models/list-all-models-and-their-properties
# https://openrouter.ai/docs/api-reference/limits, read 2026-12-31 (copies of November 2026).
# Whether the schema is enforced depends on the model and on who serves it. ``require_parameters`` leaves out those who
# would ignore it; if nobody is left (503) or the model refuses it (4xx), it is asked again with the schema only in the
# prompt. No temperature is sent, because it would leave out the models without one. The headers that tell OpenRouter
# which application is calling are optional and are not sent. The list of models may be answered without a key.


def _openrouter(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    return "/chat/completions", {
        "model": model, "max_tokens": MAX_TOKENS, "messages": _messages(_with_schema(q), q.user),
        "response_format": {"type": "json_schema", "json_schema": {"name": q.name, "strict": True, "schema": q.schema}},
        "provider": {"require_parameters": True},
    }  # fmt: skip


def _openrouter_plain(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    path, body = _compatible_plain(model, q, effort)
    return path, {**body, "max_tokens": MAX_TOKENS}


# --- Ollama --------------------------------------------------------------------------
# https://docs.ollama.com/api/chat, https://docs.ollama.com/api/tags
# https://docs.ollama.com/capabilities/structured-outputs, read 2026-12-31. It advises temperature 0 and the schema
# also in the prompt.


def _ollama(model: str, q: Question, effort: str) -> tuple[str, dict[str, Any]]:
    return "/api/chat", {
        "model": model, "stream": False, "think": False, "format": q.schema,
        "options": {"temperature": 0, "num_predict": LOCAL_TOKENS, "num_ctx": LOCAL_CONTEXT},
        "messages": _messages(_with_schema(q), q.user),
    }  # fmt: skip


def _ollama_answer(r: Mapping[str, Any]) -> str:
    if r.get("done_reason") == "length":
        raise _incomplete("length")
    return str(r["message"]["content"])


PROVIDERS: dict[str, Provider] = {
    p.id: p
    for p in (
        Provider("anthropic", "Anthropic", "https://api.anthropic.com", "/v1/models?limit=1000", _anthropic, _anthropic_answer),
        Provider("openai", "OpenAI", "https://api.openai.com/v1", "/models", _openai, _chat_answer),
        Provider("openrouter", "OpenRouter", "https://openrouter.ai/api/v1", "/models", _openrouter, _chat_answer,
                 plain=_openrouter_plain, key_path="/key"),
        Provider("xai", "xAI", "https://api.grok.com/v1", "/models", _xai, _responses_answer),
        Provider("deepseek", "DeepSeek", "https://api.deepseek.com", "/models", _deepseek, _chat_answer, strict=False),
        Provider("openai_compatible", "OpenAI-compatible", "", "/models", _compatible, _chat_answer,
                 needs_secret=False, strict=False, plain=_compatible_plain),
        Provider("ollama", "Ollama", "http://127.0.0.1:11434", "/api/tags", _ollama, _ollama_answer,
                 needs_secret=False, hosted=False, list_key="models", list_id="name"),
    )
}  # fmt: skip
# what a server answers when it does not take the format it was asked for, and not because of the key or the load
FORMAT_REFUSED = (400, 404, 422, 503)
# what can be set in a connection, besides the provider
CONNECTION_KEYS = {"provider", "url", "secret_env", "ca", "allow_http", "effort"}


def connection_url(cfg: Mapping[str, Any]) -> str:
    """The address given, or the default one of the provider."""
    return str(cfg.get("url") or PROVIDERS[str(cfg["provider"])].url)


def is_hosted(cfg: Mapping[str, Any]) -> bool:
    """Whether figures leave the installation, as far as can be known: a compatible server may be anywhere."""
    return PROVIDERS[str(cfg["provider"])].hosted


def check_connection(name: str, cfg: Mapping[str, Any]) -> None:
    """What can be known without calling anyone."""
    provider = PROVIDERS.get(str(cfg.get("provider", "")))
    if provider is None:
        public = msg("model_provider_not_valid", options=", ".join(PROVIDERS))
        raise ConfigError(f"models.{name}: provider: options: {', '.join(PROVIDERS)}", public=public)
    if not connection_url(cfg):
        raise ConfigError(f"models.{name}: this provider needs url", public=msg("connection_url_required"))
    if provider.needs_secret and not cfg.get("secret_env"):
        raise ConfigError(f"models.{name}: this provider needs secret_env", public=msg("model_secret_missing"))
    if str(cfg.get("effort", "")) not in EFFORTS:
        raise ConfigError(f"models.{name}: effort: options: low, medium, high")


class ModelConnection:
    """A connection with a provider. Safe to use from several threads: each question opens its own client."""

    def __init__(self, name: str, cfg: Mapping[str, Any], env: Mapping[str, str], network: Network | None = None):
        """``network``: which internal addresses may be reached, for the ones entered from the web."""
        check_connection(name, cfg)
        self.name, self.provider, self.network = name, PROVIDERS[str(cfg["provider"])], network
        self.url, self.effort = connection_url(cfg), str(cfg.get("effort", ""))
        self.ca, self.allow_http = cfg.get("ca"), bool(cfg.get("allow_http"))
        self._without_format: set[str] = set()  # models that refused the format
        self.key = ""
        if cfg.get("secret_env"):
            self.key = env.get(str(cfg["secret_env"]), "")
            if not self.key:
                text = f"environment variable {cfg['secret_env']} is not set"
                raise ConfigError(text, public=msg("model_secret_missing"))
        self._client(1)  # a wrong address or certificate is known now

    def _client(self, seconds: float) -> Client:
        return Client(
            self.url, self.provider.headers(self.key), ca=self.ca, allow_http=self.allow_http,
            wait=max(0.05, seconds), attempts=1, network=self.network, name=urlsplit(self.url).hostname or "",
            max_response=MAX_BODY,
        )  # fmt: skip

    def models(self, seconds: float = 30) -> list[str]:
        """The models the server offers. With Ollama they are the ones already downloaded."""
        p = self.provider
        if p.key_path and self.key:
            self._client(seconds).json("GET", p.key_path)
        try:
            found = self._client(seconds).json("GET", p.list_path)[p.list_key]
            names = {str(m[p.list_id]) for m in found}
            return sorted(x for x in names if 0 < len(x) <= MAX_MODEL_NAME and x.isprintable())[:MAX_MODELS]
        except (KeyError, TypeError) as e:
            raise ExternalServiceError(msg("llm_bad_server_response")) from e

    def ask(self, model: str, question: Question, seconds: float) -> str:
        """The text of the answer, which should be JSON. It is not checked here."""
        until, plain = time.monotonic() + seconds, self.provider.plain
        r: Any = None
        refused = 0
        if plain is None or model not in self._without_format:
            path, body = self.provider.request(model, question, self.effort)
            try:
                r = self._client(seconds).json("POST", path, body)
            except ExternalServiceError as e:
                if plain is None or e.status_code not in FORMAT_REFUSED:
                    raise
                refused = e.status_code
        if r is None and plain is not None:
            path, body = plain(model, question, self.effort)
            r = self._client(until - time.monotonic()).json("POST", path, body)
            if refused != 503:  # that one may be over the next time
                self._without_format.add(model)
        try:
            return self.provider.answer(r)
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise ExternalServiceError(msg("llm_bad_response")) from e

    def ping(self, model: str, seconds: float = 60) -> int:
        """Milliseconds the model takes to answer next to nothing."""
        start = time.monotonic()
        parse_json(self.ask(model, Question(PING, "ping", PING_SCHEMA, "ping"), seconds))
        return round(1_000 * (time.monotonic() - start))


def parse_json(text: str) -> dict[str, Any]:
    """The JSON object of an answer, even if the model put something around it."""
    if len(text) > MAX_ANSWER:
        raise ExternalServiceError(msg("llm_too_long"))
    start, end = text.find("{"), text.rfind("}")
    try:
        data = json.loads(text[start : end + 1])
    except (ValueError, RecursionError) as e:
        raise ExternalServiceError(msg("llm_no_json")) from e
    if not isinstance(data, dict):
        raise ExternalServiceError(msg("llm_no_json"))
    return data


def failure(e: Exception, seconds: float) -> Message:
    """Why a model did not answer, without anything the provider wrote."""
    public = getattr(e, "public", "")
    if isinstance(e.__cause__, TimeoutError) or "timed out" in str(e):
        return msg("reviewer_timeout", seconds=round(seconds))
    if isinstance(public, Message):
        return public
    return e.args[0] if e.args and isinstance(e.args[0], Message) else msg("llm_bad_response")
