"""Git subprocess wrapper and staged unified diff parser for CommitGuard."""

import re
import subprocess
from pathlib import Path
from typing import List, Optional, Tuple

from commitguard.models import DiffChunk

HUNK_HEADER_REGEX = re.compile(
    r"^@@\s+-(?P<old_start>\d+)(?:,(?P<old_count>\d+))?\s+\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))?\s+@@"
)
BINARY_DIFF_REGEX = re.compile(
    r'^Binary files (?P<old>/dev/null|"a/(?:[^"\\]|\\.)*"|a/.*?) and (?P<new>/dev/null|"b/(?:[^"\\]|\\.)*"|b/.*?) differ$'
)


class GitDiffError(RuntimeError):
    """Raised when staged diff extraction fails or cwd is not a git repository."""


_GIT_UNESCAPE_MAP = {
    '"': '"',
    "\\": "\\",
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}
_GIT_UNESCAPE_REGEX = re.compile(r'((?:\\[0-7]{3})+)|\\(["\\abfnrtv])')
_QUOTED_TOKEN_PREFIX_REGEX = re.compile(r'^("(?:[^"\\]|\\.)*")\s+(.+)$')


def _replace_git_escape(match: re.Match[str]) -> str:
    """Decode an octal UTF-8 escape sequence or single-character C-escape."""
    octal_seq = match.group(1)
    if octal_seq is not None:
        raw_bytes = bytes(int(part, 8) for part in octal_seq.split("\\")[1:])
        return raw_bytes.decode("utf-8", errors="replace")
    return _GIT_UNESCAPE_MAP[match.group(2)]


def _unquote_git_path(raw: str) -> str:
    """Unquote a C-escaped git path if wrapped in double quotes."""
    raw = raw.strip()
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        inner = raw[1:-1]
        return _GIT_UNESCAPE_REGEX.sub(_replace_git_escape, inner)
    return raw


def _strip_diff_prefix(path_str: str, prefix: str) -> str:
    """Strip git diff a/ or b/ prefix after unquoting."""
    unquoted = _unquote_git_path(path_str)
    if unquoted.startswith(prefix):
        return unquoted[len(prefix):]
    return unquoted


def _extract_paths_from_diff_header(header_rest: str) -> Tuple[str, str]:
    """Extract (old_path, new_path) from the remainder of a 'diff --git ' line."""
    rest = header_rest.strip()
    if not rest:
        return "", ""

    # Fast symmetric case for unquoted paths (handles spaces and single quotes cleanly):
    # e.g. "a/src/my cool 'module'.py b/src/my cool 'module'.py"
    if not rest.startswith('"') and '"' not in rest and rest.startswith("a/"):
        if len(rest) % 2 == 1:
            mid = len(rest) // 2
            if rest[mid] == " ":
                left = rest[:mid]
                right = rest[mid + 1:]
                if left.startswith("a/") and right.startswith("b/") and left[2:] == right[2:]:
                    rel = left[2:]
                    return rel, rel

        # Asymmetric unquoted (e.g. rename): look for ' b/' boundary
        idx = rest.find(" b/")
        if idx != -1:
            left = rest[:idx]
            right = rest[idx + 1:]
            if left.startswith("a/") and right.startswith("b/"):
                return left[2:], right[2:]

    # Quoted paths: preserve quotes so _strip_diff_prefix/_unquote_git_path decodes C-escapes
    if rest.startswith('"'):
        m_quoted = _QUOTED_TOKEN_PREFIX_REGEX.match(rest)
        if m_quoted:
            return (
                _strip_diff_prefix(m_quoted.group(1), "a/"),
                _strip_diff_prefix(m_quoted.group(2), "b/"),
            )
    elif '"' in rest:
        idx = rest.find(' "b/')
        if idx == -1:
            idx = rest.rfind(' "')
        if idx != -1:
            return (
                _strip_diff_prefix(rest[:idx], "a/"),
                _strip_diff_prefix(rest[idx + 1:], "b/"),
            )

    parts = rest.split(" ", 1)
    if len(parts) == 2:
        return _strip_diff_prefix(parts[0], "a/"), _strip_diff_prefix(parts[1], "b/")
    return _strip_diff_prefix(rest, "a/"), _strip_diff_prefix(rest, "b/")


def _parse_binary_diff_line(line: str) -> Optional[Tuple[str, str]]:
    """Parse 'Binary files <old> and <new> differ', handling ' and ' inside paths and C-quotes."""
    if not (line.startswith("Binary files ") and line.endswith(" differ")):
        return None
    body = line[13:-7]
    if '"' not in body and body.startswith("a/") and (len(body) - 5) >= 4 and (len(body) - 5) % 2 == 0:
        half = (len(body) - 5) // 2
        if (
            body[half : half + 5] == " and "
            and body[:half].startswith("a/")
            and body[half + 5 :].startswith("b/")
            and body[2:half] == body[half + 7 :]
        ):
            return body[:half], body[half + 5 :]

    m_bin = BINARY_DIFF_REGEX.match(line)
    if m_bin:
        return _unquote_git_path(m_bin.group("old")), _unquote_git_path(m_bin.group("new"))
    return None


def parse_unified_diff(diff_text: str) -> List[DiffChunk]:
    """Parse unified diff text into DiffChunk objects with 1-indexed staged line numbers."""
    if not diff_text or not diff_text.strip():
        return []

    raw_lines = diff_text.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    chunks: List[DiffChunk] = []
    current_chunk: Optional[DiffChunk] = None
    current_line_no = 0
    in_hunk = False
    old_rem = 0
    new_rem = 0

    for raw_line in raw_lines:
        line = raw_line[:-1] if raw_line.endswith("\r") else raw_line

        if in_hunk and current_chunk is not None:
            if line.startswith("@@"):
                m_hunk = HUNK_HEADER_REGEX.match(line)
                if m_hunk:
                    current_line_no = int(m_hunk.group("new_start"))
                    old_count_str = m_hunk.group("old_count")
                    new_count_str = m_hunk.group("new_count")
                    old_rem = int(old_count_str) if old_count_str is not None else 1
                    new_rem = int(new_count_str) if new_count_str is not None else 1
                    in_hunk = old_rem > 0 or new_rem > 0
                    continue

            if line.startswith(("+", "-", " ", "\\")):
                if line.startswith("+"):
                    if not current_chunk.is_deleted and not current_chunk.is_binary:
                        current_chunk.added_lines.append((current_line_no, line[1:]))
                    current_line_no += 1
                    new_rem -= 1
                elif line.startswith("-"):
                    old_rem -= 1
                elif line.startswith(" "):
                    current_line_no += 1
                    old_rem -= 1
                    new_rem -= 1
                elif line.startswith("\\"):
                    # "\ No newline at end of file" does not affect line counters
                    pass

                if old_rem <= 0 and new_rem <= 0:
                    in_hunk = False
                continue

            if not line.startswith("diff --git "):
                continue
            in_hunk = False

        if line.startswith("diff --git "):
            if current_chunk is not None:
                chunks.append(current_chunk)

            old_path, new_path = _extract_paths_from_diff_header(line[11:])
            current_chunk = DiffChunk(
                file_path=new_path or old_path,
                added_lines=[],
                is_binary=False,
                is_deleted=False,
            )
            in_hunk = False
            old_rem = 0
            new_rem = 0
            continue

        if current_chunk is None:
            continue

        if line.startswith("deleted file mode "):
            current_chunk.is_deleted = True
            current_chunk.added_lines.clear()
            continue

        if line.startswith(("new file mode ", "similarity index ", "rename from ")):
            continue

        if line.startswith("rename to "):
            current_chunk.file_path = _unquote_git_path(line[10:])
            continue

        if line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            current_chunk.is_binary = True
            current_chunk.added_lines.clear()
            bin_paths = _parse_binary_diff_line(line)
            if bin_paths is not None:
                old_bin, new_bin = bin_paths
                if new_bin == "/dev/null":
                    current_chunk.is_deleted = True
                    current_chunk.file_path = old_bin[2:] if old_bin.startswith("a/") else old_bin
                else:
                    current_chunk.file_path = new_bin[2:] if new_bin.startswith("b/") else new_bin
            continue

        if line.startswith("--- "):
            src = _unquote_git_path(line[4:])
            if src != "/dev/null" and not current_chunk.file_path:
                current_chunk.file_path = src[2:] if src.startswith("a/") else src
            continue

        if line.startswith("+++ "):
            target = _unquote_git_path(line[4:])
            if target == "/dev/null":
                current_chunk.is_deleted = True
                current_chunk.added_lines.clear()
            else:
                current_chunk.file_path = target[2:] if target.startswith("b/") else target
            continue

        if line.startswith("@@"):
            m_hunk = HUNK_HEADER_REGEX.match(line)
            if m_hunk:
                current_line_no = int(m_hunk.group("new_start"))
                old_count_str = m_hunk.group("old_count")
                new_count_str = m_hunk.group("new_count")
                old_rem = int(old_count_str) if old_count_str is not None else 1
                new_rem = int(new_count_str) if new_count_str is not None else 1
                in_hunk = old_rem > 0 or new_rem > 0
                continue

    if current_chunk is not None:
        chunks.append(current_chunk)

    return chunks


def get_staged_diff(cwd: Optional[Path] = None) -> List[DiffChunk]:
    """Extract and parse staged git changes via `git diff --cached --unified=3`."""
    work_dir = Path(cwd) if cwd is not None else None
    if work_dir is not None and not work_dir.is_dir():
        raise GitDiffError(f"Working directory does not exist: {work_dir}")

    try:
        wt_check = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=work_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitDiffError("Git executable not found in PATH.") from exc
    except OSError as exc:
        raise GitDiffError(f"Failed to execute git: {exc}") from exc

    if wt_check.returncode != 0 or wt_check.stdout.strip().lower() != "true":
        err_msg = wt_check.stderr.strip() or "Not inside a git work tree."
        raise GitDiffError(f"Not a git repository: {err_msg}")

    try:
        diff_proc = subprocess.run(
            [
                "git",
                "-c",
                "core.quotepath=false",
                "diff",
                "--cached",
                "--unified=3",
                "--no-color",
            ],
            cwd=work_dir,
            capture_output=True,
            text=False,
            check=False,
        )
    except OSError as exc:
        raise GitDiffError(f"Failed to run git diff --cached: {exc}") from exc

    if diff_proc.returncode != 0:
        err_text = diff_proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitDiffError(f"git diff --cached failed (exit {diff_proc.returncode}): {err_text}")

    stdout_text = diff_proc.stdout.decode("utf-8", errors="replace")
    if not stdout_text.strip():
        return []

    return parse_unified_diff(stdout_text)


def get_raw_staged_diff(cwd: Optional[Path] = None) -> str:
    """Extract raw unified diff string of staged changes via `git diff --cached --unified=3 --no-color`."""
    work_dir = Path(cwd) if cwd is not None else None
    if work_dir is not None and not work_dir.is_dir():
        raise GitDiffError(f"Working directory does not exist: {work_dir}")

    try:
        wt_check = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=work_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except FileNotFoundError as exc:
        raise GitDiffError("Git executable not found in PATH.") from exc
    except OSError as exc:
        raise GitDiffError(f"Failed to execute git: {exc}") from exc

    if wt_check.returncode != 0 or wt_check.stdout.strip().lower() != "true":
        err_msg = wt_check.stderr.strip() or "Not inside a git work tree."
        raise GitDiffError(f"Not a git repository: {err_msg}")

    try:
        diff_proc = subprocess.run(
            [
                "git",
                "-c",
                "core.quotepath=false",
                "diff",
                "--cached",
                "--unified=3",
                "--no-color",
            ],
            cwd=work_dir,
            capture_output=True,
            text=False,
            check=False,
        )
    except OSError as exc:
        raise GitDiffError(f"Failed to run git diff --cached: {exc}") from exc

    if diff_proc.returncode != 0:
        err_text = diff_proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitDiffError(f"git diff --cached failed (exit {diff_proc.returncode}): {err_text}")

    return diff_proc.stdout.decode("utf-8", errors="replace")

