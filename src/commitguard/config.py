"""Configuration loader and schema for CommitGuard."""

from enum import Enum
from pathlib import Path
from typing import List, Optional, Any, Union
import yaml
from pydantic import BaseModel, Field, field_validator

from commitguard.models import Severity


class AIProvider(str, Enum):
    GEMINI = "gemini"
    OPENAI = "openai"
    OLLAMA = "ollama"


DEFAULT_RULES = [
    "Flag SQL injection and unparameterized database queries",
    "Flag missing error handling, bare except blocks, and unhandled promises",
    "Flag potential XSS vulnerabilities and unsanitized user inputs",
    "Flag resource leaks, unclosed connections, and unclosed file handles",
]

DEFAULT_IGNORE = [
    "tests/**",
    "test/**",
    "*_test.py",
    "test_*.py",
    "*.lock",
    "package-lock.json",
    "poetry.lock",
    "yarn.lock",
    "docs/**",
    "*.md",
    "*.png",
    "*.jpg",
    "*.svg",
]


class ReviewConfig(BaseModel):
    severity_threshold: Severity = Severity.CRITICAL
    rules: List[str] = Field(default_factory=lambda: list(DEFAULT_RULES))
    max_diff_lines: int = Field(default=800, ge=0)

    @field_validator("severity_threshold", mode="before")
    @classmethod
    def normalize_severity(cls, v: Any) -> Any:
        if isinstance(v, str):
            v_upper = v.strip().upper()
            return Severity(v_upper)
        return v

    @field_validator("max_diff_lines", mode="before")
    @classmethod
    def reject_bool_max_diff_lines(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("max_diff_lines must be an integer, not a boolean")
        return v


class AIConfig(BaseModel):
    provider: AIProvider = AIProvider.GEMINI
    model: Optional[str] = None
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    timeout: float = Field(default=30.0, gt=0.0)

    @field_validator("provider", mode="before")
    @classmethod
    def normalize_provider(cls, v: Any) -> Any:
        if isinstance(v, str):
            v_lower = v.strip().lower()
            return AIProvider(v_lower)
        return v

    def get_effective_model(self) -> str:
        if self.model and self.model.strip():
            return self.model.strip()
        defaults = {
            AIProvider.GEMINI: "gemini-2.5-flash",
            AIProvider.OPENAI: "gpt-4o-mini",
            AIProvider.OLLAMA: "llama3.2",
        }
        return defaults.get(self.provider, "gemini-2.5-flash")


class SecretsConfig(BaseModel):
    entropy_threshold: float = Field(default=4.5, ge=0.0)


class CommitGuardConfig(BaseModel):
    review: ReviewConfig = Field(default_factory=ReviewConfig)
    ignore: List[str] = Field(default_factory=lambda: list(DEFAULT_IGNORE))
    ai: AIConfig = Field(default_factory=AIConfig)
    secrets: SecretsConfig = Field(default_factory=SecretsConfig)

    @classmethod
    def load(cls, path: Optional[Union[Path, str]] = None) -> "CommitGuardConfig":
        if path is None:
            default_path = Path(".commitguard.yaml")
            if not default_path.is_file():
                return cls()
            path = default_path
        else:
            path = Path(path)
            if not path.is_file():
                raise FileNotFoundError(f"Configuration file not found: {path}")

        try:
            with open(path, "r", encoding="utf-8") as f:
                content = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise ValueError(f"Invalid YAML in configuration file {path}: {e}") from e

        if content is None:
            return cls()

        if not isinstance(content, dict):
            raise ValueError(f"Configuration file {path} must contain a YAML mapping/dictionary")

        if content == {}:
            return cls()

        return cls.model_validate(content)


def generate_default_yaml() -> str:
    """Returns a complete, well-commented starter configuration YAML."""
    return """# CommitGuard Configuration (.commitguard.yaml)
# Automated Pre-Commit Security & Context-Aware AI Code Reviewer

review:
  # Minimum severity level to block commits (CRITICAL, WARNING, INFO)
  severity_threshold: CRITICAL
  # Maximum diff lines sent to AI reviewer before truncation
  max_diff_lines: 800
  # Custom review rules for AI Pass 2
  rules:
    - "Flag SQL injection and unparameterized database queries"
    - "Flag missing error handling, bare except blocks, and unhandled promises"
    - "Flag potential XSS vulnerabilities and unsanitized user inputs"
    - "Flag resource leaks, unclosed connections, and unclosed file handles"

ignore:
  - "tests/**"
  - "test/**"
  - "*_test.py"
  - "test_*.py"
  - "*.lock"
  - "package-lock.json"
  - "poetry.lock"
  - "yarn.lock"
  - "docs/**"
  - "*.md"
  - "*.png"
  - "*.jpg"
  - "*.svg"

ai:
  # Provider: gemini, openai, or ollama
  provider: gemini
  # Model name (default: gemini-2.5-flash for gemini, gpt-4o-mini for openai, llama3.2 for ollama)
  # model: gemini-2.5-flash
  temperature: 0.1
  timeout: 30.0

secrets:
  # Shannon entropy threshold for high-entropy secret detection
  entropy_threshold: 4.5
"""
