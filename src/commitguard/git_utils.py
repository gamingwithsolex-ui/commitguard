"""Git integration and unified diff parsing utilities for CommitGuard."""

from commitguard.core.git import (
    GitDiffError,
    get_staged_diff,
    get_raw_staged_diff,
    parse_unified_diff,
)
from commitguard.hook import (
    GitHookError,
    find_git_dir,
    get_hook_script,
    install_hook,
)

__all__ = [
    "GitDiffError",
    "get_staged_diff",
    "get_raw_staged_diff",
    "parse_unified_diff",
    "GitHookError",
    "find_git_dir",
    "get_hook_script",
    "install_hook",
]
