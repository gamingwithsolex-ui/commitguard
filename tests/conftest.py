"""Shared pytest fixtures and environment configuration for CommitGuard tests."""

import os
import shutil
from pathlib import Path

# On Windows, ensure Git's sh.exe is in PATH for pre-commit hook execution tests
if os.name == "nt" and not shutil.which("sh"):
    for git_candidate in [
        Path(r"C:\Program Files\Git\bin"),
        Path(r"C:\Program Files\Git\usr\bin"),
        Path(r"C:\Program Files (x86)\Git\bin"),
    ]:
        if (git_candidate / "sh.exe").is_file():
            os.environ["PATH"] = f"{git_candidate};{os.environ.get('PATH', '')}"
            break
