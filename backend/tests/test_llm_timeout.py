"""
Tests for the baseline LLM call timeout.

Regression for the Pass-1 (primary analysis) ReadTimeout: that call didn't
pass a timeout, so it used httpx's short 300s default and got cut off while
DeepSeek-R1 was still reasoning (~170s) on a large prompt. _call_llm now falls
back to the configured llm_timeout for every call that doesn't specify one.
"""
import inspect

import pytest

from app.config import Settings
from app.local_analyzer import LocalAnalyzer


def test_config_has_baseline_llm_timeout():
    s = Settings()
    # Generous enough for a slow reasoning model's full think+generate cycle.
    assert s.llm_timeout >= 300
    # Narrative pass keeps its own (>=) timeout.
    assert s.narrative_timeout >= s.llm_timeout or s.narrative_timeout >= 300


@pytest.mark.asyncio
async def test_call_llm_defaults_timeout_to_config():
    """When no timeout is passed, _call_llm uses settings.llm_timeout."""
    captured = {}

    async def fake_chat(**kwargs):
        captured.update(kwargs)
        return "{}"

    a = LocalAnalyzer.__new__(LocalAnalyzer)
    class _LM:
        chat = staticmethod(fake_chat)
    a.lm = _LM()

    await a._call_llm("sys", "user")
    assert captured.get("timeout")
    assert captured["timeout"] >= 300


@pytest.mark.asyncio
async def test_call_llm_explicit_timeout_wins():
    """An explicit timeout (e.g. the narrative pass's) overrides the default."""
    captured = {}

    async def fake_chat(**kwargs):
        captured.update(kwargs)
        return "{}"

    a = LocalAnalyzer.__new__(LocalAnalyzer)
    class _LM:
        chat = staticmethod(fake_chat)
    a.lm = _LM()

    await a._call_llm("sys", "user", timeout=999)
    assert captured["timeout"] == 999


@pytest.mark.asyncio
@pytest.mark.parametrize("system, disabled", [("Write JSON.\n/no_think", True),
                                              ("Write JSON.", False)])
async def test_no_think_is_also_sent_as_a_request_setting(monkeypatch, system, disabled):
    """Qwen3.6 and later ignore the text /no_think."""
    from app.lm_client import LMStudioClient
    sent = {}

    async def fake_post(self, client, payload):
        sent.update(payload)

        class Response:
            status_code = 200
            raise_for_status = staticmethod(lambda: None)
        return Response(), {"choices": [{"message": {"content": "{}"}}]}

    monkeypatch.setattr(LMStudioClient, "_post_stream", fake_post)
    client = LMStudioClient()
    client._api_format = "openai"
    await client.chat([{"role": "system", "content": system},
                       {"role": "user", "content": "text ending in /no_think"}])
    assert (sent.get("reasoning_effort") == "none") is disabled


@pytest.mark.asyncio
@pytest.mark.parametrize("system, enforced", [("Write JSON.\n/no_think", True),
                                              ("Write JSON.", False)])
async def test_schema_is_not_sent_to_a_thinking_model(monkeypatch, system, enforced):
    """LM Studio returns an empty answer when both are on."""
    from app.lm_client import LMStudioClient
    sent = []

    async def fake_post(self, client, payload):
        sent.append(payload)

        class Response:
            status_code = 400 if "response_format" in payload else 200
            raise_for_status = staticmethod(lambda: None)
            json = staticmethod(lambda: {"error": "response_format is not supported"})
        return Response(), {"choices": [{"message": {"content": "{}"}}]}

    monkeypatch.setattr(LMStudioClient, "_post_stream", fake_post)
    client = LMStudioClient()
    client._api_format = "openai"
    out = await client.chat([{"role": "system", "content": system}], schema={"type": "object"})
    assert ("response_format" in sent[0]) is enforced
    # A server that cannot do it is asked again without it.
    assert out == "{}" and "response_format" not in sent[-1]


@pytest.mark.asyncio
async def test_status_names_the_configured_model_not_the_first_listed(monkeypatch):
    import httpx
    from app.lm_client import LMStudioClient
    client = LMStudioClient()
    client._api_format = "openai"
    listed = {"data": [{"id": "another-model"}, {"id": client.settings.lm_studio_model}]}

    async def get(self, url):
        return httpx.Response(200, json=listed)
    monkeypatch.setattr(httpx.AsyncClient, "get", get)
    assert await client.get_loaded_model() == client.settings.lm_studio_model
