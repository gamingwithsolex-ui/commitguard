"""Shannon entropy calculation and token filtering for Pass 1 secret detection."""

from collections import Counter
import math
import re
from typing import List, Tuple

UUID_REGEX = re.compile(
    r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$"
)
HEX_REGEX = re.compile(r"^[0-9a-fA-F]+$")
SRI_HASH_REGEX = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]+$")

# Matches quoted string literals (>= 20 chars) and unquoted assignment values (>= 20 chars)
QUOTED_LITERAL_REGEX = re.compile(r"""["']([A-Za-z0-9_+\-=/!@#$%^&*.:{}]{20,})["']""")
UNQUOTED_ASSIGN_REGEX = re.compile(
    r"""[:=]\s*(?:(?i:bearer)\s+)?([A-Za-z0-9_+\-=/]{20,})(?:\s|$|#|[,;])"""
)
SECRET_CONTEXT_REGEX = re.compile(
    r"""(?i)\b(\w*(?:secret|token|key|password|passwd|pwd|auth|credential|private|signing|bearer|api_key|apikey|access_key)\w*)["']?\s*(?<![=!<>:])(?:=(?!=)|:(?!:))\s*(?:bearer\s+|[\[\(]\s*)?$"""
)
_URL_USERINFO_REGEX = re.compile(r"^https?://[^/\s:@]*:[^/\s@]+@")
_HASH_KEY_SUFFIXES = ("hash", "checksum", "digest", "sha1", "sha256", "sha512", "md5")

PLACEHOLDER_WORDS = (
    "test",
    "example",
    "dummy",
    "mock",
    "placeholder",
    "fake",
    "changeme",
    "your_",
    "sample",
    "replace_with",
    "insert_",
)
_PLACEHOLDER_REGEX = re.compile(
    r"(?i)(?:(?<![a-z])(?:test|example|dummy|mock|placeholder|fake|changeme|sample|replace_with)(?![a-z])|(?<![a-z])(?:your_|insert_))"
)


def calculate_shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy H = -sum(p * log2(p)) in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    if len(counts) <= 1:
        return 0.0
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


# Alias preserved for API compatibility
calculate_entropy = calculate_shannon_entropy


def is_benign_literal(token: str) -> bool:
    """Return True if token is a UUID, placeholder, URI/ARN, or SRI integrity hash."""
    if UUID_REGEX.match(token):
        return True

    if _PLACEHOLDER_REGEX.search(token):
        return True

    lower = token.lower()
    if lower.startswith(("http://", "https://")):
        if not _URL_USERINFO_REGEX.match(lower):
            return True
    elif lower.startswith(("s3://", "gs://", "arn:aws:")):
        return True

    if SRI_HASH_REGEX.match(token):
        return True

    return False


def is_suppressed_token(token: str, has_assignment_context: bool = False) -> bool:
    """Return True if token should be suppressed (too short, UUID, hash, URI, or placeholder)."""
    if len(token) < 20:
        return True

    if is_benign_literal(token):
        return True

    if HEX_REGEX.match(token):
        # Suppress pure hex hashes (SHA-1, SHA-256, MD5, git commit hashes) unless
        # explicitly paired with a secret assignment context.
        if not has_assignment_context:
            return True

    return False


def is_high_entropy(
    token: str,
    threshold: float = 4.5,
    has_assignment_context: bool = False,
) -> bool:
    """Evaluate whether a token exceeds Shannon entropy thresholds after suppressions."""
    if is_suppressed_token(token, has_assignment_context=has_assignment_context):
        return False

    entropy = calculate_shannon_entropy(token)
    if HEX_REGEX.match(token):
        hex_threshold = min(3.8, threshold) if threshold <= 4.5 else 3.8 + (threshold - 4.5)
        return entropy >= hex_threshold

    return entropy >= threshold


def _has_secret_assignment_context(prefix: str) -> bool:
    """Return True if prefix immediately assigns to a secret-like key (excluding hash/digest keys)."""
    ctx_match = SECRET_CONTEXT_REGEX.search(prefix)
    if ctx_match is None:
        return False
    key_name = ctx_match.group(1).lower()
    if key_name.endswith(_HASH_KEY_SUFFIXES):
        return False
    return True


def extract_entropy_candidates(line: str) -> List[Tuple[str, bool, Tuple[int, int]]]:
    """Extract candidate high-entropy tokens from a line with assignment context flags."""
    has_quotes = '"' in line or "'" in line
    has_assign = "=" in line or ":" in line
    if not has_quotes and not has_assign:
        return []

    if (not has_quotes or QUOTED_LITERAL_REGEX.search(line) is None) and (
        not has_assign or UNQUOTED_ASSIGN_REGEX.search(line) is None
    ):
        return []

    candidates: List[Tuple[str, bool, Tuple[int, int]]] = []
    seen_spans: set[Tuple[int, int]] = set()

    if has_quotes:
        for match in QUOTED_LITERAL_REGEX.finditer(line):
            span = match.span(1)
            prefix = line[: match.start()]
            has_context = _has_secret_assignment_context(prefix)
            candidates.append((match.group(1), has_context, span))
            seen_spans.add(span)

    if has_assign:
        for match in UNQUOTED_ASSIGN_REGEX.finditer(line):
            span = match.span(1)
            if span in seen_spans:
                continue
            prefix = line[: match.start() + 1]
            has_context = _has_secret_assignment_context(prefix)
            candidates.append((match.group(1), has_context, span))
            seen_spans.add(span)

    return candidates
