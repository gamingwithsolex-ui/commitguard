"""Pass 1 offline secret detection engine (regex + Shannon entropy)."""

import re
from typing import List, Optional, Tuple

from commitguard.config import SecretsConfig
from commitguard.core.entropy import (
    UNQUOTED_ASSIGN_REGEX,
    calculate_shannon_entropy,
    extract_entropy_candidates,
    is_benign_literal,
    is_high_entropy,
)
from commitguard.models import DiffChunk, SecretFinding

# Precompiled vendor & generic credential regexes (compiled at module load time)
AWS_ACCESS_KEY_REGEX = re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b")
AWS_SECRET_KEY_REGEX = re.compile(
    r"""(?i)(?:aws_secret_access_key|aws_secret_key|secret_access_key|secret_key)["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?"""
)
STRIPE_KEY_REGEX = re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,}|rk_live_[0-9a-zA-Z]{24,})\b")
OPENAI_KEY_REGEX = re.compile(
    r"\b(sk-[a-zA-Z0-9]{20,}|sk-proj-[a-zA-Z0-9_-]{40,}|sk-admin-[a-zA-Z0-9_-]{40,}|sk-svcacct-[a-zA-Z0-9_-]{40,})\b"
)
GEMINI_KEY_REGEX = re.compile(r"\bAIzaSy[0-9A-Za-z_-]{32,35}\b")
GITHUB_TOKEN_REGEX = re.compile(
    r"\b(ghp_[0-9a-zA-Z]{36,100}|github_pat_[0-9a-zA-Z_]{20,100}|gho_[0-9a-zA-Z]{36,100}|ghs_[0-9a-zA-Z]{36,100}|ghr_[0-9a-zA-Z]{36,100})\b"
)
PRIVATE_KEY_REGEX = re.compile(r"-----BEGIN (?:[A-Z0-9_-]+ )?PRIVATE KEY(?: BLOCK)?-----")
GENERIC_CREDENTIAL_REGEX = re.compile(
    r"""(?i)\b(?P<key>[A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|AUTHORIZATION|DATABASE_URL)\w*)["']?\s*(?<![=!<>:])(?:=(?!=)|:(?!:))\s*(?:"(?P<dq>[^"\r\n]{8,})"|'(?P<sq>[^'\r\n]{8,})'|(?P<uq>(?:bearer\s+)?[^\s"'#;,{}()\[\]]{8,}))"""
)

VENDOR_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", AWS_ACCESS_KEY_REGEX),
    ("AWS Secret Access Key", AWS_SECRET_KEY_REGEX),
    ("Stripe Live Key", STRIPE_KEY_REGEX),
    ("OpenAI API Key", OPENAI_KEY_REGEX),
    ("Gemini API Key", GEMINI_KEY_REGEX),
    ("GitHub Token", GITHUB_TOKEN_REGEX),
    ("Private Key", PRIVATE_KEY_REGEX),
]

_CODE_EXPRESSION_PREFIXES = (
    "os.",
    "sys.",
    "process.env",
    "env.",
    "environ",
    "self.",
    "cls.",
    "config.",
    "settings.",
    "getattr(",
    "getenv(",
)


def mask_secret(secret: str, prefix_len: int = 4, suffix_len: int = 4) -> str:
    """Mask a detected secret safely, preserving only small boundary hints."""
    s = secret.strip()
    if s.startswith("-----BEGIN"):
        return "-----BEGIN ... PRIVATE KEY-----"
    if prefix_len == 4 and s.startswith(("sk_live_", "rk_live_")) and len(s) > 16:
        prefix_len = 8
    if len(s) <= prefix_len + suffix_len:
        return f"{s[:2]}...{s[-2:]}" if len(s) > 4 else "***"
    return f"{s[:prefix_len]}...{s[-suffix_len:]}"


def _spans_overlap(a: Tuple[int, int], b: Tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


_SNAKE_IDENT_REGEX = re.compile(r"^(?:[a-z]+(?:_[a-z]+)+|[A-Z]+(?:_[A-Z]+)+)$")
_CAMEL_IDENT_REGEX = re.compile(r"^(?:[a-z]{2,}(?:[A-Z][a-z]{1,})+|[A-Z][a-z]+(?:[A-Z][a-z]{1,})+)$")
_DOTTED_IDENT_REGEX = re.compile(r"^[A-Za-z_]+(?:\.[A-Za-z_]+)+$")
_BEARER_PREFIX_REGEX = re.compile(r"(?i)^bearer\s+")
_HASH_KEY_SUFFIXES = ("hash", "checksum", "digest", "sha1", "sha256", "sha512", "md5")


def _is_unquoted_code_expression(
    full_match: str,
    captured_val: str,
    is_quoted: Optional[bool] = None,
    next_char: str = "",
) -> bool:
    """Return True if a generic assignment value is an unquoted code lookup/call/identifier."""
    stripped_match = full_match.rstrip()
    is_quoted_val = (
        is_quoted
        if is_quoted is not None
        else (
            stripped_match.endswith(('"', "'"))
            and (f'"{captured_val}"' in full_match or f"'{captured_val}'" in full_match)
        )
    )
    if is_quoted_val:
        return False

    if next_char in ("(", "["):
        return True

    val = _BEARER_PREFIX_REGEX.sub("", captured_val)
    lower_val = val.lower()
    if any(lower_val.startswith(prefix) for prefix in _CODE_EXPRESSION_PREFIXES):
        return True
    if any(ch in val for ch in ("(", ")", "[", "]", "{", "}")):
        return True
    if lower_val in ("undefined", "none_value", "null", "none", "true", "false"):
        return True
    if _DOTTED_IDENT_REGEX.match(val):
        return True
    if _SNAKE_IDENT_REGEX.match(val) or _CAMEL_IDENT_REGEX.match(val):
        return True
    return False


_GENERIC_KEYWORDS = ("pass", "secret", "token", "key", "auth", "database_url")


def _line_might_match_vendor(secret_type: str, line_text: str, lower_line: str, has_assign: bool) -> bool:
    """Fast C-level substring pre-filter mathematically required by each vendor regex."""
    if secret_type == "AWS Access Key ID":
        return "AKIA" in line_text or "ASIA" in line_text or "ABIA" in line_text or "ACCA" in line_text
    if secret_type == "AWS Secret Access Key":
        return has_assign and "secret" in lower_line and "key" in lower_line
    if secret_type == "Stripe Live Key":
        return "_live_" in line_text
    if secret_type == "OpenAI API Key":
        return "sk-" in line_text
    if secret_type == "Gemini API Key":
        return "AIzaSy" in line_text
    if secret_type == "GitHub Token":
        return (
            "ghp_" in line_text
            or "github_pat_" in line_text
            or "gho_" in line_text
            or "ghs_" in line_text
            or "ghr_" in line_text
        )
    if secret_type == "Private Key":
        return "-----BEGIN" in line_text
    return True


def scan_secrets(
    chunks: List[DiffChunk], config: Optional[SecretsConfig] = None
) -> List[SecretFinding]:
    """Pass 1: Scan staged DiffChunks for vendor secret patterns and high-entropy tokens."""
    if not chunks:
        return []

    effective_config = config or SecretsConfig()
    threshold = effective_config.entropy_threshold
    findings: List[SecretFinding] = []

    for chunk in chunks:
        if chunk.is_deleted or chunk.is_binary:
            continue

        file_path = chunk.file_path
        for line_no, line_text in chunk.added_lines:
            if not line_text or len(line_text) < 14:
                continue

            matched_spans: List[Tuple[int, int]] = []
            has_assign = "=" in line_text or ":" in line_text
            has_quotes = '"' in line_text or "'" in line_text
            lower_line = line_text.lower() if has_assign else ""

            # Tier 1a: High-precision vendor credential & private key regexes
            if len(line_text) >= 20 and (
                "sk-" in line_text
                or "_live_" in line_text
                or "AIzaSy" in line_text
                or "ghp_" in line_text
                or "github_pat_" in line_text
                or "gho_" in line_text
                or "ghs_" in line_text
                or "ghr_" in line_text
                or "AKIA" in line_text
                or "ASIA" in line_text
                or "ABIA" in line_text
                or "ACCA" in line_text
                or "-----BEGIN" in line_text
                or (has_assign and "secret" in lower_line and "key" in lower_line)
            ):
                for secret_type, pattern in VENDOR_PATTERNS:
                    if not _line_might_match_vendor(secret_type, line_text, lower_line, has_assign):
                        continue
                    first_match = pattern.search(line_text)
                    if first_match is None:
                        continue
                    for match in pattern.finditer(line_text):
                        group_idx = 1 if match.lastindex else 0
                        raw = match.group(group_idx)
                        span = match.span(group_idx)
                        if matched_spans and any(_spans_overlap(span, s) for s in matched_spans):
                            continue
                        matched_spans.append(span)
                        findings.append(
                            SecretFinding(
                                file=file_path,
                                line=line_no,
                                secret_type=secret_type,
                                masked_value=mask_secret(raw),
                                raw_match=raw,
                            )
                        )

            # Tier 1b: Generic .env / YAML / JSON / code credential assignment regex
            if has_assign and (
                "pass" in lower_line
                or "secret" in lower_line
                or "token" in lower_line
                or "key" in lower_line
                or "auth" in lower_line
                or "database_url" in lower_line
            ):
                first_gen = GENERIC_CREDENTIAL_REGEX.search(line_text)
                if first_gen is not None:
                    for match in GENERIC_CREDENTIAL_REGEX.finditer(line_text):
                        key_name = match.group("key")
                        if key_name.lower().endswith(_HASH_KEY_SUFFIXES):
                            continue

                        if match.group("dq") is not None:
                            raw = match.group("dq")
                            span = match.span("dq")
                            is_quoted = True
                        elif match.group("sq") is not None:
                            raw = match.group("sq")
                            span = match.span("sq")
                            is_quoted = True
                        else:
                            raw = match.group("uq")
                            span = match.span("uq")
                            is_quoted = False

                        if len(raw.strip()) < 8:
                            continue
                        if matched_spans and any(_spans_overlap(span, s) for s in matched_spans):
                            continue
                        if is_benign_literal(raw):
                            continue
                        next_char = line_text[span[1] : span[1] + 1]
                        if _is_unquoted_code_expression(
                            match.group(0), raw, is_quoted=is_quoted, next_char=next_char
                        ):
                            continue
                        matched_spans.append(span)
                        findings.append(
                            SecretFinding(
                                file=file_path,
                                line=line_no,
                                secret_type="Generic Credential",
                                masked_value=mask_secret(raw),
                                raw_match=raw,
                            )
                        )

            # Tier 2: Shannon entropy scan on candidate literals not already matched
            if len(line_text) >= 21 and (
                has_quotes or (has_assign and UNQUOTED_ASSIGN_REGEX.search(line_text) is not None)
            ):
                for token, has_context, span in extract_entropy_candidates(line_text):
                    if matched_spans and any(_spans_overlap(span, s) for s in matched_spans):
                        continue
                    if is_high_entropy(
                        token, threshold=threshold, has_assignment_context=has_context
                    ):
                        ent = calculate_shannon_entropy(token)
                        matched_spans.append(span)
                        findings.append(
                            SecretFinding(
                                file=file_path,
                                line=line_no,
                                secret_type=f"High-Entropy String (H={ent:.2f})",
                                masked_value=mask_secret(token),
                                raw_match=token,
                            )
                        )

    return findings
