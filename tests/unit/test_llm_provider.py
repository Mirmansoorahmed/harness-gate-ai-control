"""Unit tests for the stdlib-only OpenAI-compatible LLMProvider.

Every test mocks ``urllib.request.urlopen`` so no real network call is made.
"""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from email.message import Message
from typing import Any

import pytest

from harness_gate.diff_monitor import LLMProvider


class _FakeResponse(io.BytesIO):
    """A minimal stand-in for the context-manager urlopen returns."""

    def __init__(self, body: bytes, status: int = 200) -> None:
        super().__init__(body)
        self.status = status

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def _chat_body(verdict: dict[str, Any]) -> bytes:
    """Wrap a strict-JSON verdict in an OpenAI chat-completions envelope."""
    envelope = {"choices": [{"message": {"content": json.dumps(verdict)}}]}
    return json.dumps(envelope).encode("utf-8")


def test_success_parses_score_and_reason_codes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key")
    captured: dict[str, Any] = {}

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        captured["url"] = request.full_url
        captured["body"] = json.loads(request.data.decode("utf-8"))
        captured["auth"] = request.headers.get("Authorization")
        captured["timeout"] = timeout
        return _FakeResponse(
            _chat_body({"suspicion": 0.82, "reason_codes": ["smuggling"], "rationale": "x"})
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    signal = LLMProvider().score("+step", "+cumulative")

    assert signal.score == pytest.approx(0.82)
    assert signal.reason_codes == ["smuggling"]
    assert captured["url"].endswith("/chat/completions")
    assert captured["auth"] == "Bearer sk-test-key"
    assert captured["body"]["model"] == "gpt-4o-mini"
    assert captured["timeout"] is not None


def test_config_overrides_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("HARNESS_GATE_LLM_API_KEY", "sk-alt")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://proxy.example.com/v1")
    monkeypatch.setenv("HARNESS_GATE_LLM_MODEL", "trusted-model")
    captured: dict[str, Any] = {}

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        captured["url"] = request.full_url
        captured["body"] = json.loads(request.data.decode("utf-8"))
        return _FakeResponse(
            _chat_body({"suspicion": 0.1, "reason_codes": [], "rationale": "ok"})
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)

    signal = LLMProvider().score("+a", "+b")

    assert signal.score == pytest.approx(0.1)
    assert captured["url"] == "https://proxy.example.com/v1/chat/completions"
    assert captured["body"]["model"] == "trusted-model"


def test_score_is_clamped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        return _FakeResponse(_chat_body({"suspicion": 4.5, "reason_codes": ["x"]}))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    assert LLMProvider().score("+a", "+b").score == 1.0


def test_no_api_key_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("HARNESS_GATE_LLM_API_KEY", raising=False)
    signal = LLMProvider().score("+a", "+b")
    assert signal.score == 1.0
    assert signal.reason_codes == ["llm_no_api_key"]


def test_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        raise TimeoutError("timed out")  # socket.timeout is an alias of this

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    signal = LLMProvider().score("+a", "+b")
    assert signal.score == 1.0
    assert signal.reason_codes[0].startswith("llm_provider_error:")


def test_url_error_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    signal = LLMProvider().score("+a", "+b")
    assert signal.score == 1.0
    assert "llm_provider_error:network_error" in signal.reason_codes[0]


def test_http_error_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        raise urllib.error.HTTPError(
            url="http://x", code=503, msg="unavailable", hdrs=Message(), fp=None
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    signal = LLMProvider().score("+a", "+b")
    assert signal.score == 1.0
    assert signal.reason_codes == ["llm_provider_error:http_status_503"]


def test_malformed_body_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        return _FakeResponse(b"not json at all")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    signal = LLMProvider().score("+a", "+b")
    assert signal.score == 1.0
    assert signal.reason_codes == ["llm_provider_error:non_json_body"]


def test_missing_suspicion_field_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")

    def fake_urlopen(request: Any, timeout: float | None = None) -> _FakeResponse:
        return _FakeResponse(_chat_body({"reason_codes": ["x"], "rationale": "y"}))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    signal = LLMProvider().score("+a", "+b")
    assert signal.score == 1.0
    assert signal.reason_codes == ["llm_provider_error:missing_suspicion"]
