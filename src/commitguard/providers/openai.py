"""OpenAI-compatible LLM review provider for CommitGuard."""

import json
import os
import httpx

from commitguard.config import CommitGuardConfig
from commitguard.models import ReviewResult
from commitguard.providers.base import BaseLLMProvider, build_review_prompt
from commitguard.providers.gemini import extract_json_payload, check_response_status


class OpenAIProvider(BaseLLMProvider):
    """OpenAI-compatible Chat Completions API provider."""

    def review(self, sanitized_diff: str, config: CommitGuardConfig) -> ReviewResult:
        if not sanitized_diff or not sanitized_diff.strip():
            return ReviewResult(summary="Empty diff", findings=[])

        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise ValueError(
                "OPENAI_API_KEY environment variable is not set. "
                "Please set OPENAI_API_KEY or configure another provider in .commitguard.yaml."
            )

        model = config.ai.get_effective_model()
        url = "https://api.openai.com/v1/chat/completions"

        prompt = build_review_prompt(sanitized_diff, config)
        payload = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": "You are CommitGuard, an automated pre-commit security and code reviewer. Always respond with valid JSON matching the ReviewResult schema.",
                },
                {"role": "user", "content": prompt},
            ],
            "temperature": config.ai.temperature,
            "response_format": {"type": "json_object"},
        }

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        with httpx.Client(timeout=config.ai.timeout) as client:
            resp = client.post(url, json=payload, headers=headers)
            check_response_status(resp, url)
            data = resp.json()

        try:
            choices = data.get("choices", [])
            if not choices:
                return ReviewResult(summary="No choices returned by OpenAI", findings=[])
            content_text = choices[0]["message"]["content"]
        except (KeyError, IndexError) as e:
            raise ValueError(f"Malformed OpenAI API response structure: {data}") from e

        cleaned = extract_json_payload(content_text)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as e:
            raise ValueError(f"Failed to parse LLM JSON response: {content_text}") from e

        return ReviewResult.model_validate(parsed)
