"""Unit tests for CommitGuard multi-provider AI Reviewer abstraction."""

import json
import httpx
import pytest

from commitguard.config import CommitGuardConfig, AIConfig, AIProvider
from commitguard.core.reviewer import get_provider, run_ai_review
from commitguard.models import ReviewResult, ReviewFinding, Severity, FindingCategory
from commitguard.providers.base import BaseLLMProvider, build_review_prompt
from commitguard.providers.gemini import GeminiProvider
from commitguard.providers.openai import OpenAIProvider
from commitguard.providers.ollama import OllamaProvider


def test_build_review_prompt_includes_rules_and_diff():
    """build_review_prompt formats rules and diff into structured prompt."""
    cfg = CommitGuardConfig()
    prompt = build_review_prompt("+ query = f'SELECT * FROM {user}'", cfg)
    assert "Repository Review Rules:" in prompt
    assert "SELECT * FROM" in prompt
    assert "CRITICAL" in prompt
    assert "ReviewResult" in prompt or "findings" in prompt


def test_get_provider_factory():
    """get_provider instantiates the correct provider based on config."""
    gem_cfg = CommitGuardConfig(ai=AIConfig(provider=AIProvider.GEMINI))
    assert isinstance(get_provider(gem_cfg), GeminiProvider)

    oai_cfg = CommitGuardConfig(ai=AIConfig(provider=AIProvider.OPENAI))
    assert isinstance(get_provider(oai_cfg), OpenAIProvider)

    oll_cfg = CommitGuardConfig(ai=AIConfig(provider=AIProvider.OLLAMA))
    assert isinstance(get_provider(oll_cfg), OllamaProvider)


def test_gemini_provider_empty_diff():
    """GeminiProvider returns empty ReviewResult on empty diff without network call."""
    provider = GeminiProvider()
    res = provider.review("", CommitGuardConfig())
    assert isinstance(res, ReviewResult)
    assert res.summary == "Empty diff"
    assert res.findings == []


def test_gemini_provider_missing_key_raises(monkeypatch):
    """GeminiProvider raises ValueError if GEMINI_API_KEY is not set."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    provider = GeminiProvider()
    with pytest.raises(ValueError, match="GEMINI_API_KEY environment variable is not set"):
        provider.review("+ x = 1", CommitGuardConfig())


def test_gemini_provider_mock_review(monkeypatch):
    """GeminiProvider executes cleanly over mocked HTTP transport."""
    monkeypatch.setenv("GEMINI_API_KEY", "test-mock-key")
    payload = {
        "summary": "Gemini found SQL injection",
        "findings": [
            {
                "file": "db.py",
                "line": 10,
                "severity": "CRITICAL",
                "category": "SECURITY",
                "message": "Raw SQL injection vulnerability",
                "suggested_fix": "Use parameterized query",
            }
        ],
    }
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
        )
    )
    monkeypatch.setattr(httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req))

    provider = GeminiProvider()
    res = provider.review("+ query = f'SELECT * FROM {id}'", CommitGuardConfig())
    assert isinstance(res, ReviewResult)
    assert res.summary == "Gemini found SQL injection"
    assert len(res.findings) == 1
    assert res.findings[0].severity == Severity.CRITICAL


def test_openai_provider_mock_review(monkeypatch):
    """OpenAIProvider executes cleanly over mocked HTTP transport."""
    monkeypatch.setenv("OPENAI_API_KEY", "test-openai-key")
    payload = {
        "summary": "OpenAI review passed",
        "findings": [],
    }
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(payload)}}]},
        )
    )
    monkeypatch.setattr(httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req))

    provider = OpenAIProvider()
    res = provider.review("+ def hello(): pass", CommitGuardConfig(ai=AIConfig(provider=AIProvider.OPENAI)))
    assert isinstance(res, ReviewResult)
    assert res.summary == "OpenAI review passed"
    assert res.findings == []


def test_ollama_provider_mock_review(monkeypatch):
    """OllamaProvider executes cleanly over mocked HTTP transport."""
    payload = {
        "summary": "Ollama local review passed",
        "findings": [],
    }
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={"message": {"content": json.dumps(payload)}},
        )
    )
    monkeypatch.setattr(httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req))

    provider = OllamaProvider()
    res = provider.review("+ def local_fn(): pass", CommitGuardConfig(ai=AIConfig(provider=AIProvider.OLLAMA)))
    assert isinstance(res, ReviewResult)
    assert res.summary == "Ollama local review passed"


def test_run_ai_review_orchestrator(monkeypatch):
    """run_ai_review dispatches to configured provider cleanly."""
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    payload = {"summary": "All good", "findings": []}
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
        )
    )
    monkeypatch.setattr(httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req))

    cfg = CommitGuardConfig()
    res = run_ai_review("+ clean = True", cfg)
    assert isinstance(res, ReviewResult)
    assert res.summary == "All good"
