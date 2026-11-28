"""Pre-commit hook generator and installer for CommitGuard."""

import os
import stat
import subprocess
from pathlib import Path
from typing import Optional


class GitHookError(RuntimeError):
    """Raised when git hook installation fails or git repository is not found."""
    pass


def get_hook_script() -> str:
    """Returns the POSIX shell pre-commit hook script."""
    return """#!/bin/sh
# CommitGuard pre-commit hook
# https://github.com/gamingwithsolex-ui/commitguard

if [ "$COMMITGUARD_BYPASS" = "1" ]; then
    echo "[commitguard] Bypass active via COMMITGUARD_BYPASS=1. Skipping checks."
    exit 0
fi

if command -v commitguard >/dev/null 2>&1; then
    commitguard check
    exit $?
elif [ -f "./.venv/Scripts/commitguard.exe" ]; then
    "./.venv/Scripts/commitguard.exe" check
    exit $?
elif [ -f "./.venv/bin/commitguard" ]; then
    "./.venv/bin/commitguard" check
    exit $?
elif command -v py >/dev/null 2>&1; then
    py -m commitguard check
    exit $?
elif command -v python >/dev/null 2>&1; then
    python -m commitguard check
    exit $?
elif command -v python3 >/dev/null 2>&1; then
    python3 -m commitguard check
    exit $?
else
    echo "[commitguard] Error: CommitGuard executable not found in PATH or virtual environment."
    echo "[commitguard] Please activate your virtual environment or run: pip install -e ."
    echo "[commitguard] To commit anyway, use: git commit --no-verify"
    exit 1
fi
"""


def _resolve_gitdir_file(candidate: Path, base_dir: Path, root: Path) -> Optional[Path]:
    """Parse a .git file containing 'gitdir: ...' and return the resolved directory if valid."""
    try:
        content = candidate.read_text(encoding="utf-8").strip()
        if content.startswith("gitdir:"):
            ref_dir = content.split(":", 1)[1].strip()
            if not ref_dir:
                return None
            resolved = (base_dir / ref_dir).resolve()
            if resolved != root / ".git" and resolved.is_dir():
                return resolved
    except Exception:
        pass
    return None


def find_git_dir(start_dir: Optional[Path] = None) -> Optional[Path]:
    """Locate the .git directory starting from start_dir or current working directory."""
    current = (start_dir or Path.cwd()).resolve()
    root = Path(current.anchor)

    # First check git rev-parse --git-dir via subprocess
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--git-dir"],
            cwd=current,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            raw_git_dir = Path(result.stdout.strip())
            if not raw_git_dir.is_absolute():
                raw_git_dir = (current / raw_git_dir).resolve()
            # Exclude filesystem root .git (e.g. C:\.git or /.git) as accidental/system artifact
            if raw_git_dir != root / ".git" and raw_git_dir.is_dir():
                return raw_git_dir
    except (FileNotFoundError, PermissionError):
        pass

    # Fallback to traversing upwards looking for .git, stopping before drive/root directory
    for path in [current] + list(current.parents):
        if path == root:
            break
        candidate = path / ".git"
        if candidate.exists():
            if candidate.is_dir():
                return candidate
            elif candidate.is_file():
                # Handle git submodule / worktree .git file (gitdir: ...)
                resolved = _resolve_gitdir_file(candidate, path, root)
                if resolved is not None:
                    return resolved
    return None


def install_hook(git_dir: Optional[Path] = None) -> Path:
    """Installs the CommitGuard pre-commit hook into the git repository."""
    resolved_git_dir: Optional[Path] = None

    if git_dir is not None:
        p = Path(git_dir).resolve()
        root = Path(p.anchor)
        if p.name == ".git" and p.is_dir():
            resolved_git_dir = p
        elif p.name == ".git" and p.is_file():
            resolved_git_dir = _resolve_gitdir_file(p, p.parent, root)
        elif (p / ".git").is_dir():
            resolved_git_dir = p / ".git"
        elif (p / ".git").is_file():
            resolved_git_dir = _resolve_gitdir_file(p / ".git", p, root)
        elif p.is_dir() and ((p / "HEAD").is_file() or (p / "objects").is_dir()):
            resolved_git_dir = p
    else:
        resolved_git_dir = find_git_dir()

    if resolved_git_dir is None or not resolved_git_dir.is_dir():
        raise GitHookError(
            "Not a git repository (or any of the parent directories). "
            "Please run 'git init' first or provide a valid git repository path."
        )

    hooks_dir = resolved_git_dir / "hooks"
    hook_path = hooks_dir / "pre-commit"
    script_content = get_hook_script()

    try:
        hooks_dir.mkdir(parents=True, exist_ok=True)
        # Write using LF line endings for POSIX shell compatibility
        hook_path.write_text(script_content.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    except OSError as e:
        raise GitHookError(f"Failed to install pre-commit hook at {hook_path}: {e}") from e

    # Set executable permissions (chmod 0o755)
    try:
        current_mode = hook_path.stat().st_mode
        hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH | stat.S_IRUSR | stat.S_IWUSR)
    except Exception:
        pass

    return hook_path
