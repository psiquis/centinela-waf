"""How each provider is called, against a server that imitates the shape in its documentation."""

from __future__ import annotations

import json
import threading
from typing import Any

import pytest

from oaw.config import parse_config
from oaw.errors import ConfigError, ExternalServiceError, OAWError
from oaw.http import Network
from oaw.llm import PROVIDERS, ModelConnection, Question, failure, parse_json
from oaw.messages import Message

SCHEMA = {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"], "additionalProperties": False}
QUESTION = Question("the instructions", "the figures", SCHEMA, "review")
TEXT = '{"a": "b"}'
CHAT = {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": TEXT, "refusal": None}}]}
ANSWERS: dict[str, Any] = {
    "ollama": {"message": {"role": "assistant", "content": TEXT}, "done": True, "done_reason": "stop"},
    "anthropic": {"content": [{"type": "thinking", "thinking": "x"}, {"type": "text", "text": TEXT}], "stop_reason": "end_turn"},
    "openai": CHAT, "deepseek": CHAT, "openai_compatible": CHAT, "openrouter": CHAT,
    "xai": {"status": "completed", "incomplete_details": None, "output": [
        {"type": "reasoning", "summary": []},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": TEXT, "annotations": []}]}]},
}  # fmt: skip


def connection(kind: str, url: str, **more: Any) -> ModelConnection:
    return ModelConnection("x", {"provider": kind, "url": url, "secret_env": "K", **more}, {"K": "the-key"})


def test_every_provider_is_covered() -> None:
    assert set(ANSWERS) == set(PROVIDERS)


@pytest.mark.parametrize("kind", ANSWERS)
def test_question_and_answer(server: Any, kind: str) -> None:
    server.responds = lambda _: (200, ANSWERS[kind])
    assert parse_json(connection(kind, server.url).ask("the-model", QUESTION, 5)) == {"a": "b"}
    (r,) = server.requests
    body = r["json"]
    assert r["method"] == "POST" and body["model"] == "the-model"
    headers = {k.lower(): v for k, v in r["headers"].items()}
    if kind == "anthropic":
        assert headers["x-api-key"] == "the-key" and headers["anthropic-version"] == "2026-10-21"
        assert "authorization" not in headers
    else:
        assert headers["authorization"] == "Bearer the-key"
    schema_in_prompt = json.dumps(SCHEMA) in json.dumps(
        body["messages"] if "messages" in body else body["input"]
    ).replace('\\"', '"')
    path = r["path"]
    if kind == "ollama":
        assert path == "/api/chat" and body["format"] == SCHEMA and schema_in_prompt
        assert body["stream"] is False and body["think"] is False and body["options"]["temperature"] == 0
        assert body["options"]["num_ctx"] >= 8_192 and body["options"]["num_predict"] >= 1_000
    elif kind == "anthropic":
        assert path == "/v1/messages" and body["system"] == "the instructions" and body["max_tokens"] >= 4_000
        assert body["output_config"] == {"format": {"type": "json_schema", "schema": SCHEMA}}
        assert not {"temperature", "top_p", "top_k", "output_format"} & set(body)  # version 2026-10-21 refuses them
    elif kind == "openai":
        assert path == "/chat/completions" and "max_tokens" not in body and body["max_completion_tokens"]
        wanted = {"type": "json_schema", "json_schema": {"name": "review", "strict": True, "schema": SCHEMA}}
        assert body["response_format"] == wanted
    elif kind == "openrouter":
        assert path == "/chat/completions" and body["max_tokens"] >= 4_000 and "temperature" not in body
        wanted = {"type": "json_schema", "json_schema": {"name": "review", "strict": True, "schema": SCHEMA}}
        assert (
            body["response_format"] == wanted and body["provider"] == {"require_parameters": True} and schema_in_prompt
        )
        assert not {"http-referer", "x-openrouter-title", "x-title"} & set(headers)
    elif kind == "xai":
        assert path == "/responses" and body["store"] is False
        assert body["text"] == {"format": {"type": "json_schema", "name": "review", "schema": SCHEMA}}
        assert [m["role"] for m in body["input"]] == ["system", "user"]
    else:
        assert path == "/chat/completions" and body["response_format"] == {"type": "json_object"}
        assert schema_in_prompt and "JSON" in body["messages"][0]["content"]
        assert (body.get("thinking") == {"type": "disabled"}) is (kind == "deepseek")


def test_effort(server: Any) -> None:
    server.responds = lambda _: (200, ANSWERS["anthropic"])
    connection("anthropic", server.url, effort="high").ask("m", QUESTION, 5)
    assert server.requests[0]["json"]["output_config"]["effort"] == "high"
    server.responds = lambda _: (200, CHAT)
    connection("openai", server.url, effort="low").ask("m", QUESTION, 5)
    assert server.requests[1]["json"]["reasoning_effort"] == "low"


@pytest.mark.parametrize("kind", ["openrouter", "openai_compatible"])
@pytest.mark.parametrize("status", [400, 404, 422, 503])
def test_a_model_without_that_format(server: Any, kind: str, status: int) -> None:
    server.responds = lambda r: (status, {}) if "response_format" in r["json"] else (200, CHAT)
    c = connection(kind, server.url)
    assert parse_json(c.ask("vendor/model:free", QUESTION, 5)) == {"a": "b"}
    second = server.requests[1]["json"]
    assert second["model"] == "vendor/model:free" and "provider" not in second
    assert json.dumps(SCHEMA) in second["messages"][0]["content"]
    # it is remembered, unless it was a lack of whoever serves it
    c.ask("vendor/model:free", QUESTION, 5)
    assert len(server.requests) == (4 if status == 503 else 3)
    c.ask("vendor/other", QUESTION, 5)
    assert "response_format" in server.requests[-2]["json"]


@pytest.mark.parametrize("status", [401, 402, 429, 500])
def test_what_is_not_about_the_format_is_not_asked_again(server: Any, status: int) -> None:
    server.responds = lambda _: (status, {"error": {"code": status, "message": "x"}})
    with pytest.raises(ExternalServiceError) as e:
        connection("openrouter", server.url).ask("vendor/model", QUESTION, 5)
    assert e.value.status_code == status and len(server.requests) == 1
    if status == 402:
        assert "credit" in str(failure(e.value, 5))


def test_the_key_of_openrouter_is_checked_apart(server: Any) -> None:
    """Its list of models may be answered to anybody."""
    offered = {"data": [{"id": "vendor/b", "supported_parameters": []}, {"id": "vendor/a:free"}]}
    server.responds = lambda r: (200, {"data": {}} if r["path"] == "/key" else offered)
    assert connection("openrouter", server.url).models() == ["vendor/a:free", "vendor/b"]
    assert [r["path"] for r in server.requests] == ["/key", "/models"]
    server.responds = lambda r: (401, {}) if r["path"] == "/key" else (200, offered)
    with pytest.raises(ExternalServiceError):
        connection("openrouter", server.url).models()


@pytest.mark.parametrize(("kind", "path", "answer"), [
    ("ollama", "/api/tags", {"models": [{"name": "b"}, {"name": "a"}]}),
    ("anthropic", "/v1/models?limit=1000", {"data": [{"type": "model", "id": "b"}, {"id": "a"}], "has_more": False}),
    ("openai", "/models", {"object": "list", "data": [{"id": "b"}, {"id": "a"}]}),
    ("xai", "/models", {"object": "list", "data": [{"id": "b"}, {"id": "a"}]}),
    ("deepseek", "/models", {"object": "list", "data": [{"id": "b"}, {"id": "a"}]}),
])  # fmt: skip
def test_models_of_each_provider(server: Any, kind: str, path: str, answer: Any) -> None:
    server.responds = lambda _: (200, answer)
    assert connection(kind, server.url).models() == ["a", "b"]
    assert server.requests[0]["path"] == path
    server.responds = lambda _: (200, {"unexpected": 1})
    with pytest.raises(ExternalServiceError):
        connection(kind, server.url).models()


@pytest.mark.parametrize(("kind", "answer"), [
    ("anthropic", {"content": [{"type": "text", "text": "No."}], "stop_reason": "refusal"}),
    ("anthropic", {"content": [{"type": "text", "text": '{"a": '}], "stop_reason": "max_tokens"}),
    ("anthropic", {"content": [], "stop_reason": "schema_enforcement_failed"}),
    ("openai", {"choices": [{"finish_reason": "stop", "message": {"content": None, "refusal": "I cannot"}}]}),
    ("openai", {"choices": [{"finish_reason": "length", "message": {"content": '{"a"'}}]}),
    ("deepseek", {"choices": [{"finish_reason": "content_filter", "message": {"content": ""}}]}),
    ("xai", {"status": "incomplete", "incomplete_details": {"reason": "max_output_tokens"}, "output": []}),
    ("openrouter", {"choices": [{"finish_reason": "error", "error": {"code": 502}, "message": {"content": ""}}]}),
    ("ollama", {"message": {"content": '{"a"'}, "done_reason": "length"}),
])  # fmt: skip
def test_answers_that_are_not_whole(server: Any, kind: str, answer: Any) -> None:
    server.responds = lambda _: (200, answer)
    with pytest.raises(ExternalServiceError) as e:
        connection(kind, server.url).ask("m", QUESTION, 5)
    assert e.value.args[0].code == "llm_incomplete" and "cannot" not in str(e.value)


@pytest.mark.parametrize("kind", ANSWERS)
def test_an_unexpected_shape_or_status(server: Any, kind: str) -> None:
    c = connection(kind, server.url)
    for wrong in ({}, {"choices": []}, {"content": 3}, {"output": [{"type": "message"}]}, []):
        server.responds = lambda _, x=wrong: (200, x)
        try:
            text = c.ask("m", QUESTION, 5)
        except ExternalServiceError:
            continue
        with pytest.raises(ExternalServiceError):
            parse_json(text)
    server.responds = lambda _: (401, {"error": {"message": "bad key the-key"}})
    with pytest.raises(ExternalServiceError) as e:
        c.ask("m", QUESTION, 5)
    why = failure(e.value, 5)
    assert e.value.status_code == 401 and isinstance(why, Message) and "the-key" not in str(e.value) + str(why)


def test_a_slow_server(server: Any) -> None:
    """The question is given up while the server is still thinking. What is checked is that order, not a number
    of seconds: the server does not answer until the test lets it, and by then the failure is already here."""
    given_up, answered = threading.Event(), list[bool]()

    def slow(_: Any) -> tuple[int, Any]:
        answered.append(given_up.wait(60))
        return 200, ANSWERS["ollama"]

    server.responds = slow
    try:
        with pytest.raises(ExternalServiceError) as e:
            connection("ollama", server.url).ask("m", QUESTION, 0.2)
        assert not answered and getattr(failure(e.value, 0.2), "code", "") == "reviewer_timeout"
    finally:
        given_up.set()


def test_ping(server: Any) -> None:
    server.responds = lambda _: (200, {"message": {"content": '{"ok": true}'}})
    assert connection("ollama", server.url).ping("m") >= 0


def test_json_of_an_answer() -> None:
    assert parse_json('```json\n{"a": 1}\n```') == {"a": 1}
    for bad in ("", "   ", "[]", "[1]", "no", '{"a"', "{" * 100_000 + "}" * 100_000):
        with pytest.raises(ExternalServiceError):
            parse_json(bad)


def test_internal_addresses_follow_the_network_rules(server: Any) -> None:
    cfg = {"provider": "ollama", "url": server.url}
    with pytest.raises(OAWError, match="not allowed"):
        ModelConnection("x", cfg, {}, Network()).models()
    server.responds = lambda _: (200, {"models": []})
    assert ModelConnection("x", cfg, {}, Network(("127.0.0.1",))).models() == []
    with pytest.raises(OAWError, match="not allowed"):
        ModelConnection("x", {**cfg, "url": "http://169.254.169.254", "allow_http": True}, {}).models()


# --- the configuration -----------------------------------------------------------------

SERVICE = {"waf": "aws", "source": {"type": "file", "path": "x"}}


def config(**more: Any) -> Any:
    return parse_config({"services": {"shop": SERVICE}, **more})


def test_the_single_model_does_every_role() -> None:
    cfg = config(llm={"type": "ollama", "model": "m", "url": "http://127.0.0.1:1", "debate": False, "wait": 30})
    assert set(cfg.agents) == {"traffic", "advocate", "rule", "writer"}
    assert all(a == {"connection": "llm", "model": "m"} for a in cfg.agents.values())
    assert cfg.models["llm"]["provider"] == "ollama" and (cfg.review_timeout, cfg.review_budget) == (30, 120)
    openai = config(llm={"type": "openai", "model": "m", "url": "http://localhost:1/v1"}).models["llm"]
    assert openai["provider"] == "openai_compatible"
    openai = config(llm={"type": "openai", "model": "m", "url": "https://api.openai.com/v1", "secret_env": "K"}).models[
        "llm"
    ]
    assert openai["provider"] == "openai"
    assert config().agents == config().models == {}


def test_one_model_per_role() -> None:
    models = {"local": {"provider": "ollama"}, "claude": {"provider": "anthropic", "secret_env": "K"}}
    agents = {"traffic": {"connection": "local", "model": "q"}, "advocate": {"connection": "claude", "model": "c"},
              "rule": "", "budget_seconds": 60}  # fmt: skip
    cfg = config(models=models, agents=agents)
    assert cfg.agents == {"traffic": {"connection": "local", "model": "q"}, "rule": None, "writer": None,
                          "advocate": {"connection": "claude", "model": "c"}}  # fmt: skip
    assert (cfg.review_timeout, cfg.review_budget) == (60, 60)
    both = config(llm={"type": "ollama", "model": "m"}, models={"claude": models["claude"]},
                  agents={"writer": {"connection": "claude", "model": "c"}})  # fmt: skip
    assert both.agents["traffic"] == {"connection": "llm", "model": "m"} and both.agents["writer"]["model"] == "c"


@pytest.mark.parametrize(("wrong", "why"), [
    ({"llm": {"type": "ollama", "model": "m", "debate": True}}, r"\[agents\]"),
    ({"llm": {"type": "ollama", "model": "m", "judge": {}}}, r"\[agents\]"),
    ({"llm": {"type": "ollama"}}, "no model"),
    ({"llm": {"type": "gpt", "model": "m"}}, "unknown LLM"),
    ({"models": {"x": {"provider": "gpt"}}}, "provider: options"),
    ({"models": {"x": {"provider": "anthropic"}}}, "secret_env"),
    ({"models": {"x": {"provider": "openai_compatible"}}}, "needs url"),
    ({"models": {"x": {"provider": "ollama", "modle": "m"}}}, "unknown keys: modle"),
    ({"models": {"X_": {"provider": "ollama"}}}, "lowercase"),
    ({"models": {"x": {"provider": "ollama"}}, "agents": {"judge": {}}}, "unknown keys: judge"),
    ({"models": {"x": {"provider": "ollama"}}, "agents": {"rule": {"connection": "y", "model": "m"}}}, r"no \[models.y\]"),
    ({"models": {"x": {"provider": "ollama"}}, "agents": {"rule": {"connection": "x"}}}, "model is missing"),
    ({"agents": {"rule": {"connection": "x", "model": "m"}}}, r"no \[models"),
    ({"agents": {"budget_seconds": 1000}}, "between 5 and 240"),
])  # fmt: skip
def test_wrong_configuration(wrong: dict[str, Any], why: str) -> None:
    with pytest.raises(ConfigError, match=why):
        config(**wrong)
