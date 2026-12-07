"""Tests for the triage LLM client (src/services/llm_client.py).

The request format is what EnMaaS expects: model + messages +
max_completion_tokens with Bearer auth. No network — httpx.post is stubbed.
"""
from __future__ import annotations

import httpx
import pytest

from src.services import llm_client


class _LLM:
    enabled = True
    provider = "openai"
    api_key = "test-key"
    base_url = "https://llm.example.test/v1"
    model = "rits/zai-org/glm-5-3"
    system_prompt_path = ""
    skill_path = ""
    temperature = 0.0
    max_tokens = 1234
    timeout_s = 5


class _Settings:
    llm = _LLM()


@pytest.fixture()
def fake_settings(monkeypatch):
    monkeypatch.setattr(llm_client, "get_settings", lambda: _Settings())


class TestComplete:
    def test_payload_matches_enmaas_format(self, fake_settings, monkeypatch):
        captured: dict = {}

        class FakeResp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"choices": [{"message": {"content": "OK"}}]}

        def fake_post(url, json=None, headers=None, timeout=None):
            captured.update(url=url, json=json, headers=headers, timeout=timeout)
            return FakeResp()

        monkeypatch.setattr(httpx, "post", fake_post)
        assert llm_client.complete("system text", "user text") == "OK"

        assert captured["url"] == "https://llm.example.test/v1/chat/completions"
        payload = captured["json"]
        assert payload["model"] == "rits/zai-org/glm-5-3"
        assert payload["max_completion_tokens"] == 1234
        assert "max_tokens" not in payload  # EnMaaS wants max_completion_tokens
        assert [m["role"] for m in payload["messages"]] == ["system", "user"]
        assert captured["headers"]["Authorization"] == "Bearer test-key"
        assert captured["headers"]["Content-Type"] == "application/json"

    def test_model_set_to_a_url_fails_fast(self, fake_settings, monkeypatch):
        calls: list = []
        monkeypatch.setattr(httpx, "post", lambda *a, **k: calls.append(1))
        monkeypatch.setattr(
            llm_client, "get_settings",
            lambda: type("S", (), {"llm": type("L", (), {
                "model": "https://api.enmaas.devshift.net/v1",
                "api_key": "k", "base_url": "https://x/v1",
                "temperature": 0.0, "max_tokens": 10, "timeout_s": 5,
            })})(),
        )
        with pytest.raises(RuntimeError, match="llm.model is set to a URL"):
            llm_client.complete("sys", "user")
        assert calls == []  # no request was made

    def test_http_error_includes_response_body(self, fake_settings, monkeypatch):
        class FakeResp:
            text = '{"error": "model not found"}'

            def raise_for_status(self):
                raise httpx.HTTPStatusError(
                    "404 Not Found", request=None, response=self
                )

        monkeypatch.setattr(httpx, "post", lambda *a, **k: FakeResp())
        with pytest.raises(RuntimeError, match="model not found"):
            llm_client.complete("sys", "user")

    def test_null_content_raises_with_diagnostics(self, fake_settings, monkeypatch):
        # GLM reasoning models return content=null with finish_reason=length
        # when the completion budget runs out during reasoning — that must
        # raise (never return None) so the caller falls back instead of
        # crashing on reply.splitlines().
        class FakeResp:
            def raise_for_status(self):
                pass

            def json(self):
                return {
                    "choices": [{
                        "finish_reason": "length",
                        "message": {"content": None, "reasoning_content": "..."},
                    }],
                    "usage": {"completion_tokens_details": {"reasoning_tokens": 4096}},
                }

        monkeypatch.setattr(httpx, "post", lambda *a, **k: FakeResp())
        with pytest.raises(RuntimeError, match="finish_reason=length"):
            llm_client.complete("sys", "user")
        with pytest.raises(RuntimeError, match="raise llm.max_tokens"):
            llm_client.complete("sys", "user")


class TestCompleteAnthropic:
    """provider="anthropic" -> EnMaaS /v1/messages, Claude request format."""

    @pytest.fixture()
    def anthropic_settings(self, monkeypatch):
        llm = type(
            "L",
            (),
            {
                "enabled": True, "provider": "anthropic", "api_key": "test-key",
                "base_url": "https://llm.example.test/v1",
                "model": "claude-sonnet-5-5", "system_prompt_path": "",
                "skill_path": "", "temperature": 0.0, "max_tokens": 4321,
                "timeout_s": 5,
            },
        )
        monkeypatch.setattr(
            llm_client, "get_settings", lambda: type("S", (), {"llm": llm})()
        )

    def test_payload_and_headers(self, anthropic_settings, monkeypatch):
        captured: dict = {}

        class FakeResp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"content": [{"type": "text", "text": "OK"}],
                        "stop_reason": "end_turn"}

        def fake_post(url, json=None, headers=None, timeout=None):
            captured.update(url=url, json=json, headers=headers)
            return FakeResp()

        monkeypatch.setattr(httpx, "post", fake_post)
        assert llm_client.complete("system text", "user text") == "OK"

        assert captured["url"] == "https://llm.example.test/v1/messages"
        payload = captured["json"]
        assert payload["model"] == "claude-sonnet-5-5"
        assert payload["max_tokens"] == 4321
        assert payload["system"] == "system text"  # system is top-level
        assert payload["messages"] == [{"role": "user", "content": "user text"}]
        assert "max_completion_tokens" not in payload
        headers = captured["headers"]
        assert headers["x-api-key"] == "test-key"
        assert headers["anthropic-version"] == "2023-06-01"

    def test_text_blocks_are_joined(self, anthropic_settings, monkeypatch):
        class FakeResp:
            def raise_for_status(self):
                pass

            def json(self):
                return {
                    "content": [
                        {"type": "text", "text": "part one\n"},
                        {"type": "tool_use", "text": "(ignored)"},
                        {"type": "text", "text": "part two"},
                    ],
                    "stop_reason": "end_turn",
                }

        monkeypatch.setattr(httpx, "post", lambda *a, **k: FakeResp())
        assert llm_client.complete("s", "u") == "part one\n\npart two"

    def test_no_text_blocks_raises_with_stop_reason(self, anthropic_settings, monkeypatch):
        class FakeResp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"content": [], "stop_reason": "refusal",
                        "usage": {"output_tokens": 0}}

        monkeypatch.setattr(httpx, "post", lambda *a, **k: FakeResp())
        with pytest.raises(RuntimeError, match="stop_reason=refusal"):
            llm_client.complete("s", "u")


class TestGetApiKey:
    def test_config_json_key_wins(self, fake_settings, monkeypatch):
        monkeypatch.setenv("ENMAAS_API_KEY", "env-key")
        monkeypatch.setenv("LLM_API_KEY", "env-key")
        assert llm_client.get_api_key() == "test-key"

    def test_env_fallback_when_config_empty(self, fake_settings, monkeypatch):
        monkeypatch.setattr(
            llm_client, "get_settings",
            lambda: type("S", (), {"llm": type("L", (), {"api_key": ""})})(),
        )
        monkeypatch.delenv("LLM_API_KEY", raising=False)
        monkeypatch.setenv("ENMAAS_API_KEY", "env-key")
        assert llm_client.get_api_key() == "env-key"

    def test_no_key_anywhere(self, fake_settings, monkeypatch):
        monkeypatch.setattr(
            llm_client, "get_settings",
            lambda: type("S", (), {"llm": type("L", (), {"api_key": ""})})(),
        )
        monkeypatch.delenv("LLM_API_KEY", raising=False)
        monkeypatch.delenv("ENMAAS_API_KEY", raising=False)
        assert llm_client.get_api_key() == ""
