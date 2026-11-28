"""Base class and prompt builder for CommitGuard LLM review providers."""

from abc import ABC, abstractmethod
from commitguard.config import CommitGuardConfig
from commitguard.models import ReviewResult


class BaseLLMProvider(ABC):
    """Abstract base class for AI code review providers."""

    @abstractmethod
    def review(self, sanitized_diff: str, config: CommitGuardConfig) -> ReviewResult:
        """Analyze sanitized git diff and return structured ReviewResult."""
        pass


def build_review_prompt(sanitized_diff: str, config: CommitGuardConfig) -> str:
    """Build the structured review prompt containing custom rules and sanitized diff."""
    rules_text = (
        "\n".join(f"- {rule}" for rule in config.review.rules)
        if config.review.rules
        else "None specified."
    )
    return f"""You are CommitGuard, an automated pre-commit security and context-aware code review engine.
Review the following staged git diff additions for security vulnerabilities, logic bugs, syntax errors, and rule violations.

Repository Review Rules:
{rules_text}

Output Requirements:
You MUST respond with a single, valid JSON object matching this schema:
{{
  "summary": "High-level summary of the review findings",
  "findings": [
    {{
      "file": "path/to/file.py",
      "line": 12,
      "severity": "CRITICAL",
      "category": "SECURITY",
      "message": "Clear explanation of the issue or vulnerability",
      "suggested_fix": "Concrete, actionable code fix or remediation instruction"
    }}
  ]
}}

Severity Rules:
- CRITICAL: Severe security risks (SQL injection, XSS, unparameterized queries, hardcoded tokens, SSRF, RCE) or severe logic bugs causing fatal crashes.
- WARNING: Missing error handling, bare except blocks, unhandled null/None, potential resource leaks, or rule violations.
- INFO: Code style, minor formatting, missing docstrings, or optional refactoring suggestions.

If no issues are found, return {{"summary": "Code review passed cleanly with no issues found.", "findings": []}}.

Staged Diff:
```diff
{sanitized_diff}
```
"""
