"""Regex and Shannon entropy secret detection scanner for CommitGuard."""

from commitguard.core.scanner import (
    AWS_ACCESS_KEY_REGEX,
    AWS_SECRET_KEY_REGEX,
    STRIPE_KEY_REGEX,
    OPENAI_KEY_REGEX,
    GEMINI_KEY_REGEX,
    GITHUB_TOKEN_REGEX,
    PRIVATE_KEY_REGEX,
    GENERIC_CREDENTIAL_REGEX,
    VENDOR_PATTERNS,
    mask_secret,
    scan_secrets,
)
from commitguard.core.entropy import (
    calculate_shannon_entropy,
    calculate_entropy,
    is_high_entropy,
    is_benign_literal,
    is_suppressed_token,
)

__all__ = [
    "AWS_ACCESS_KEY_REGEX",
    "AWS_SECRET_KEY_REGEX",
    "STRIPE_KEY_REGEX",
    "OPENAI_KEY_REGEX",
    "GEMINI_KEY_REGEX",
    "GITHUB_TOKEN_REGEX",
    "PRIVATE_KEY_REGEX",
    "GENERIC_CREDENTIAL_REGEX",
    "VENDOR_PATTERNS",
    "mask_secret",
    "scan_secrets",
    "calculate_shannon_entropy",
    "calculate_entropy",
    "is_high_entropy",
    "is_benign_literal",
    "is_suppressed_token",
]
