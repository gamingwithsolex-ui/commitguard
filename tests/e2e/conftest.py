"""Shared pytest fixtures and utilities for CommitGuard E2E test suite."""

import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Optional, List, Tuple, Any, Dict
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner


@pytest.fixture
def cli_runner() -> CliRunner:
    """Fixture providing Typer CLI runner with separated stderr for clean assertion."""
    return CliRunner()


class GitRepoHelper:
    """Helper wrapper around a temporary git repository for testing pre-commit and git workflows."""

    def __init__(self, repo_path: Path):
        self.repo_path = repo_path

    def write_file(self, rel_path: str, content: str) -> Path:
        """Write text content to a relative path inside the repository."""
        file_path = self.repo_path / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return file_path

    def write_binary_file(self, rel_path: str, data: bytes) -> Path:
        """Write raw binary bytes to a relative path inside the repository."""
        file_path = self.repo_path / rel_path
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_bytes(data)
        return file_path

    def stage_file(self, rel_path: str, content: Optional[str] = None) -> Path:
        """Create/write a file if content provided and stage it with git add."""
        if content is not None:
            self.write_file(rel_path, content)
        subprocess.run(
            ["git", "add", rel_path],
            cwd=self.repo_path,
            check=True,
            capture_output=True,
            text=True,
        )
        return self.repo_path / rel_path

    def stage_binary(self, rel_path: str, data: bytes) -> Path:
        """Create a binary file and stage it with git add."""
        self.write_binary_file(rel_path, data)
        subprocess.run(
            ["git", "add", rel_path],
            cwd=self.repo_path,
            check=True,
            capture_output=True,
            text=True,
        )
        return self.repo_path / rel_path

    def unstage_file(self, rel_path: str) -> subprocess.CompletedProcess:
        """Unstage a file using git restore --staged."""
        return subprocess.run(
            ["git", "restore", "--staged", rel_path],
            cwd=self.repo_path,
            capture_output=True,
            text=True,
        )

    def remove_file(self, rel_path: str) -> subprocess.CompletedProcess:
        """Remove a tracked file using git rm."""
        return subprocess.run(
            ["git", "rm", rel_path],
            cwd=self.repo_path,
            capture_output=True,
            text=True,
        )

    def commit(
        self,
        message: str = "Test commit",
        no_verify: bool = False,
        env: Optional[Dict[str, str]] = None,
    ) -> subprocess.CompletedProcess:
        """Execute git commit in the test repository."""
        cmd = ["git", "commit", "-m", message]
        if no_verify:
            cmd.append("--no-verify")
        run_env = os.environ.copy()
        if env:
            run_env.update(env)
        venv_bin = str(Path(sys.executable).parent)
        run_env["PATH"] = venv_bin + os.pathsep + run_env.get("PATH", "")
        return subprocess.run(
            cmd, cwd=self.repo_path, env=run_env, capture_output=True, text=True
        )

    def install_hook(self, script_content: Optional[str] = None) -> Path:
        """Create executable pre-commit hook in .git/hooks/pre-commit."""
        hooks_dir = self.repo_path / ".git" / "hooks"
        hooks_dir.mkdir(parents=True, exist_ok=True)
        hook_path = hooks_dir / "pre-commit"

        if script_content is None:
            script_content = "#!/bin/sh\nexit 0\n"

        hook_path.write_text(script_content.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
        try:
            current_mode = hook_path.stat().st_mode
            hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH | stat.S_IRUSR)
        except Exception:
            pass
        return hook_path


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Ensure outer COMMITGUARD_BYPASS does not leak into non-bypass tests."""
    monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)


@pytest.fixture
def git_repo(tmp_path: Path) -> Path:
    """Fixture creating a temporary git repository with user identity and initial commit."""
    repo_dir = tmp_path / "test_repo"
    repo_dir.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        ["git", "init"], cwd=repo_dir, check=True, capture_output=True, text=True
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "config", "core.hooksPath", ".git/hooks"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "config", "commit.gpgsign", "false"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )

    # Initial commit so HEAD exists and branch is established
    init_readme = repo_dir / "README.md"
    init_readme.write_text("# Initial Repository\n", encoding="utf-8")
    subprocess.run(
        ["git", "add", "README.md"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=.git/hooks",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "Initial commit",
        ],
        cwd=repo_dir,
        check=True,
        capture_output=True,
        text=True,
    )

    return repo_dir


@pytest.fixture
def git_helper(git_repo: Path) -> GitRepoHelper:
    """Fixture providing helper wrapper for git operations on git_repo."""
    return GitRepoHelper(git_repo)


@pytest.fixture
def mock_gemini_review(monkeypatch):
    """Fixture ensuring 100% offline execution by setting mock credentials and intercepting network calls."""
    monkeypatch.setenv("GEMINI_API_KEY", "test-mock-gemini-key")
    monkeypatch.setenv("COMMITGUARD_OFFLINE", "1")

    try:
        import httpx

        def _mock_send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
            return httpx.Response(
                status_code=200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "text": '{"summary": "Clean code review (mock offline)", "findings": []}'
                                    }
                                ]
                            }
                        }
                    ]
                },
                request=request,
            )

        monkeypatch.setattr(httpx.Client, "send", _mock_send)
    except ImportError:
        pass

    # If commitguard providers exist, patch review methods
    try:
        from commitguard.models import ReviewResult
        import commitguard.providers.gemini as gem_module

        monkeypatch.setattr(
            gem_module.GeminiProvider,
            "review",
            MagicMock(
                return_value=ReviewResult(
                    summary="Clean code review (mock offline)", findings=[]
                )
            ),
        )
    except Exception:
        pass

    return True
