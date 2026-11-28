"""Local Ollama LLM review provider for CommitGuard (100% offline)."""

import json
import os
import httpx

from commitguard.config import CommitGuardConfig
from commitguard.models import ReviewResult
from commitguard.providers.base import BaseLLMProvider, build_review_prompt
from commitguard.providers.gemini import extract_json_payload, check_response_status


class OllamaProvider(BaseLLMProvider):
    """Local Ollama API provider for 100% offline, privacy-first AI code reviews."""

    def review(self, sanitized_diff: str, config: CommitGuardConfig) -> ReviewResult:
        if not sanitized_diff or not sanitized_diff.strip():
            return ReviewResult(summary="Empty diff", findings=[])

        model = config.ai.get_effective_model()
        base_url = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
        url = f"{base_url}/api/chat"

        prompt = build_review_prompt(sanitized_diff, config)
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
            "format": "json",
            "options": {"temperature": config.ai.temperature},
        }

        with httpx.Client(timeout=config.ai.timeout) as client:
            resp = client.post(url, json=payload, headers={"Content-Type": "application/json"})
            check_response_status(resp, url)
            data = resp.json()

        content_text = ""
        if "message" in data and isinstance(data["message"], dict) and "content" in data["message"]:
            content_text = data["message"]["content"]
        elif "response" in data:
            content_text = data["response"]
        else:
            content_text = json.dumps(data)

        cleaned = extract_json_payload(content_text)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as e:
            raise ValueError(f"Failed to parse LLM JSON response: {content_text}") from e

        return ReviewResult.model_validate(parsed)
