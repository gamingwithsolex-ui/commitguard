"""Pass 2 Context-Aware AI Reviewer orchestrator."""

from commitguard.config import CommitGuardConfig, AIProvider
from commitguard.models import ReviewResult
from commitguard.providers.base import BaseLLMProvider
from commitguard.providers.gemini import GeminiProvider
from commitguard.providers.openai import OpenAIProvider
from commitguard.providers.ollama import OllamaProvider


def get_provider(config: CommitGuardConfig) -> BaseLLMProvider:
    """Instantiate and return the configured LLM review provider."""
    provider_type = config.ai.provider
    if provider_type == AIProvider.GEMINI:
        return GeminiProvider()
    elif provider_type == AIProvider.OPENAI:
        return OpenAIProvider()
    elif provider_type == AIProvider.OLLAMA:
        return OllamaProvider()
    else:
        raise ValueError(f"Unsupported AI provider: {provider_type}")


def run_ai_review(sanitized_diff: str, config: CommitGuardConfig) -> ReviewResult:
    """Execute Pass 2 context-aware AI review on sanitized diff."""
    provider = get_provider(config)
    return provider.review(sanitized_diff, config)
