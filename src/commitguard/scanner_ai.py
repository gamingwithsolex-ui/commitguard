"""LLM provider abstraction and context-aware prompt builder for CommitGuard."""

from commitguard.core.sanitizer import sanitize_diff
from commitguard.core.reviewer import get_provider, run_ai_review
from commitguard.providers.base import BaseLLMProvider, build_review_prompt
from commitguard.providers.gemini import GeminiProvider
from commitguard.providers.openai import OpenAIProvider
from commitguard.providers.ollama import OllamaProvider

__all__ = [
    "sanitize_diff",
    "get_provider",
    "run_ai_review",
    "BaseLLMProvider",
    "build_review_prompt",
    "GeminiProvider",
    "OpenAIProvider",
    "OllamaProvider",
]
