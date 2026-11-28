"""Core scanning, diff parsing, and entropy analysis modules for CommitGuard."""

from commitguard.core.entropy import (
    calculate_entropy,
    calculate_shannon_entropy,
    is_high_entropy,
)
from commitguard.core.git import GitDiffError, get_staged_diff, parse_unified_diff
from commitguard.core.scanner import mask_secret, scan_secrets

__all__ = [
    "GitDiffError",
    "calculate_entropy",
    "calculate_shannon_entropy",
    "get_staged_diff",
    "is_high_entropy",
    "mask_secret",
    "parse_unified_diff",
    "scan_secrets",
]
