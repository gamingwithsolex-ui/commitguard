"""Gemini LLM review provider for CommitGuard."""

import json
import os
import httpx

from commitguard.config import CommitGuardConfig
from commitguard.models import ReviewResult
from commitguard.providers.base import BaseLLMProvider, build_review_prompt


def extract_json_payload(text: str) -> str:
    """Extract clean JSON text, stripping Markdown code fences if present."""
    stripped = text.strip()
    if stripped.startswith("```json"):
        stripped = stripped[7:]
    elif stripped.startswith("```"):
        stripped = stripped[3:]
    if stripped.endswith("```"):
        stripped = stripped[:-3]
    return stripped.strip()


def check_response_status(resp: httpx.Response, url: str) -> None:
    """Raise HTTPStatusError if status >= 400, ensuring request is attached for mocks."""
    if resp.status_code >= 400:
        if getattr(resp, "_request", None) is None:
            resp._request = httpx.Request("POST", url)
        resp.raise_for_status()


class GeminiProvider(BaseLLMProvider):
    """Gemini API provider using Google's Generative Language REST API."""

    def review(self, sanitized_diff: str, config: CommitGuardConfig) -> ReviewResult:
        if not sanitized_diff or not sanitized_diff.strip():
            return ReviewResult(summary="Empty diff", findings=[])

        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            raise ValueError(
                "GEMINI_API_KEY environment variable is not set. "
                "Please set GEMINI_API_KEY or configure local Ollama in .commitguard.yaml."
            )

        model = config.ai.get_effective_model()
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"

        prompt = build_review_prompt(sanitized_diff, config)
        payload = {
            "contents": [
                {
                    "parts": [{"text": prompt}],
                }
            ],
            "generationConfig": {
                "temperature": config.ai.temperature,
                "responseMimeType": "application/json",
            },
        }

        with httpx.Client(timeout=config.ai.timeout) as client:
            resp = client.post(url, json=payload, headers={"Content-Type": "application/json"})
            check_response_status(resp, url)
            data = resp.json()

        try:
            candidates = data.get("candidates", [])
            if not candidates:
                return ReviewResult(summary="No review candidates returned by Gemini", findings=[])
            part_text = candidates[0]["content"]["parts"][0]["text"]
        except (KeyError, IndexError) as e:
            raise ValueError(f"Malformed Gemini API response structure: {data}") from e

        cleaned = extract_json_payload(part_text)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as e:
            raise ValueError(f"Failed to parse LLM JSON response: {part_text}") from e

        return ReviewResult.model_validate(parsed)
