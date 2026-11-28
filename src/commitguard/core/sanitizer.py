"""Pass 2 diff sanitization and credential redaction pipeline for CommitGuard."""

import fnmatch
from pathlib import PurePosixPath
import re
from typing import List, Optional

from commitguard.config import CommitGuardConfig
from commitguard.core.entropy import (
    QUOTED_LITERAL_REGEX,
    UNQUOTED_ASSIGN_REGEX,
    is_high_entropy,
)
from commitguard.core.scanner import (
    GENERIC_CREDENTIAL_REGEX,
    VENDOR_PATTERNS,
    _is_unquoted_code_expression,
)


def _matches_ignore(file_path: str, ignore_patterns: List[str]) -> bool:
    """Return True if relative file path matches any glob ignore pattern."""
    if not file_path:
        return False
    norm_path = file_path.replace("\\", "/").lstrip("/")
    path_obj = PurePosixPath(norm_path)
    for pat in ignore_patterns:
        norm_pat = pat.replace("\\", "/").lstrip("/")
        if fnmatch.fnmatch(norm_path, norm_pat):
            return True
        if fnmatch.fnmatch(path_obj.name, norm_pat):
            return True
        if norm_pat.endswith("/**"):
            dir_prefix = norm_pat[:-3]
            if norm_path == dir_prefix or norm_path.startswith(dir_prefix + "/"):
                return True
        try:
            if path_obj.match(norm_pat):
                return True
        except Exception:
            pass
    return False


def _extract_header_path(line: str) -> Optional[str]:
    """Extract relative file path from diff header line."""
    if line.startswith("diff --git "):
        parts = line[11:].strip().split()
        if len(parts) >= 2:
            target = parts[1]
            if target.startswith("b/"):
                return target[2:].strip('"\'')
            return target.strip('"\'')
    elif line.startswith("+++ "):
        target = line[4:].strip()
        if target.startswith("b/"):
            return target[2:].strip('"\'')
        elif target != "/dev/null":
            return target.strip('"\'')
    elif line.startswith("--- "):
        src = line[4:].strip()
        if src.startswith("a/"):
            return src[2:].strip('"\'')
        elif src != "/dev/null":
            return src.strip('"\'')
    return None


def _sanitize_line(line: str, entropy_threshold: float = 4.5) -> str:
    """Redact detected credentials and high-entropy secrets from a single diff line."""
    # 1. Vendor patterns (AWS, Stripe, OpenAI, Gemini, GitHub, Private keys)
    for _, pattern in VENDOR_PATTERNS:
        line = pattern.sub("[REDACTED]", line)

    # 2. Generic credentials assignment regex
    def _generic_sub(m: re.Match[str]) -> str:
        val = m.group("dq") or m.group("sq") or m.group("uq")
        if val and not _is_unquoted_code_expression(m.group(0), val):
            return m.group(0).replace(val, "[REDACTED]")
        return m.group(0)

    line = GENERIC_CREDENTIAL_REGEX.sub(_generic_sub, line)

    # 3. Quoted literals with high Shannon entropy
    for m in QUOTED_LITERAL_REGEX.finditer(line):
        token = m.group(1)
        if is_high_entropy(token, threshold=entropy_threshold):
            line = line.replace(token, "[REDACTED]")

    # 4. Unquoted assignment values with high Shannon entropy
    for m in UNQUOTED_ASSIGN_REGEX.finditer(line):
        token = m.group(1)
        if is_high_entropy(token, threshold=entropy_threshold):
            line = line.replace(token, "[REDACTED]")

    return line


def sanitize_diff(diff_text: str, config: CommitGuardConfig) -> str:
    """
    Sanitizes raw unified diff text before sending to LLM review backends:
    - Filters out files matching `config.ignore` (e.g. *.lock, tests/**).
    - Neutralizes and redacts secrets and high-entropy tokens with [REDACTED].
    - Truncates diff text exceeding `config.review.max_diff_lines`.
    - Preserves clean code structure and diff hunk headers.
    """
    if not diff_text or not diff_text.strip():
        return ""

    ignore_patterns = config.ignore
    entropy_threshold = config.secrets.entropy_threshold
    max_lines = config.review.max_diff_lines

    lines = diff_text.splitlines()
    sanitized_lines: List[str] = []
    current_file: Optional[str] = None
    is_current_file_ignored = False

    for line in lines:
        # Check for diff file boundary
        new_path = _extract_header_path(line)
        if new_path is not None:
            current_file = new_path
            is_current_file_ignored = _matches_ignore(current_file, ignore_patterns)

        if is_current_file_ignored:
            continue

        # Skip binary diff notices
        if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            continue

        # Clean null bytes if any
        if "\x00" in line:
            line = line.replace("\x00", "")

        # Sanitize additions and diff content
        sanitized_line = _sanitize_line(line, entropy_threshold=entropy_threshold)
        sanitized_lines.append(sanitized_line)

    if not sanitized_lines:
        return ""

    # Truncation boundary check
    if max_lines > 0 and len(sanitized_lines) > max_lines:
        truncated = sanitized_lines[:max_lines]
        truncated.append(f"... [diff truncated at {max_lines} lines] ...")
        return "\n".join(truncated) + "\n"

    result = "\n".join(sanitized_lines)
    if diff_text.endswith("\n"):
        result += "\n"
    return result
