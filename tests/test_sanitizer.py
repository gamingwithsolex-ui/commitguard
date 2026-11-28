"""Unit tests for CommitGuard diff sanitization and credential redaction pipeline."""

import pytest
from commitguard.config import CommitGuardConfig, ReviewConfig
from commitguard.core.sanitizer import sanitize_diff


def test_sanitize_diff_empty_or_whitespace():
    """Empty or whitespace-only diff returns empty string."""
    assert sanitize_diff("", CommitGuardConfig()) == ""
    assert sanitize_diff("   \n\n  ", CommitGuardConfig()) == ""


def test_sanitize_diff_redacts_vendor_secrets():
    """Detected vendor API keys are replaced with [REDACTED]."""
    test_stripe_val = "sk_" + "live_1234567890abcdef12345678"
    diff_text = (
        "--- a/creds.py\n"
        "+++ b/creds.py\n"
        "@@ -1,2 +1,3 @@\n"
        "+ AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
        f"+ STRIPE = '{test_stripe_val}'\n"
    )
    sanitized = sanitize_diff(diff_text, CommitGuardConfig())
    assert "AKIAIOSFODNN7EXAMPLE" not in sanitized
    assert test_stripe_val not in sanitized
    assert "[REDACTED]" in sanitized


def test_sanitize_diff_redacts_high_entropy_strings():
    """Arbitrary high-entropy string literals are redacted."""
    diff_text = "+ SECRET = 'xK9pL2mQ5vL7wX1zR8jY4tN6bV0c'\n"
    sanitized = sanitize_diff(diff_text, CommitGuardConfig())
    assert "xK9pL2mQ5vL7wX1zR8jY4tN6bV0c" not in sanitized
    assert "[REDACTED]" in sanitized


def test_sanitize_diff_filters_ignored_patterns():
    """Files matching config ignore globs are filtered out completely."""
    diff_text = (
        "diff --git a/poetry.lock b/poetry.lock\n"
        "+++ b/poetry.lock\n"
        "+ package = 'foo'\n"
        "diff --git a/app.py b/app.py\n"
        "+++ b/app.py\n"
        "+ def run(): pass\n"
    )
    sanitized = sanitize_diff(diff_text, CommitGuardConfig())
    assert "poetry.lock" not in sanitized
    assert "app.py" in sanitized
    assert "def run(): pass" in sanitized


def test_sanitize_diff_truncation_at_max_diff_lines():
    """Diffs exceeding max_diff_lines are truncated with notice."""
    lines = [f"+ line {i}" for i in range(1, 100)]
    diff_text = "\n".join(lines)
    cfg = CommitGuardConfig(review=ReviewConfig(max_diff_lines=20))
    sanitized = sanitize_diff(diff_text, cfg)
    out_lines = sanitized.strip().splitlines()
    assert len(out_lines) == 21  # 20 lines + truncation notice
    assert "truncated at 20 lines" in sanitized.lower()


def test_sanitize_diff_exact_max_lines_not_truncated():
    """Diff with exactly max_diff_lines is not truncated."""
    lines = [f"+ line {i}" for i in range(1, 20)]
    diff_text = "\n".join(lines)
    cfg = CommitGuardConfig(review=ReviewConfig(max_diff_lines=20))
    sanitized = sanitize_diff(diff_text, cfg)
    assert "truncated" not in sanitized.lower()


def test_sanitize_diff_preserves_clean_code():
    """Clean code additions and hunk headers are preserved verbatim."""
    clean_diff = "@@ -1,3 +1,4 @@\n def calculate(x):\n+    return x * 2\n"
    sanitized = sanitize_diff(clean_diff, CommitGuardConfig())
    assert "def calculate(x):" in sanitized
    assert "return x * 2" in sanitized


def test_sanitize_diff_handles_binary_and_null_bytes():
    """Binary diff notices and null bytes are handled cleanly without error."""
    diff_text = (
        "diff --git a/image.png b/image.png\n"
        "Binary files differ\n"
        "diff --git a/app.py b/app.py\n"
        "+ clean_code = True\x00\n"
    )
    sanitized = sanitize_diff(diff_text, CommitGuardConfig())
    assert "clean_code = True" in sanitized
    assert "\x00" not in sanitized
