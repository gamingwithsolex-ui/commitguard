"""Tests for CommitGuard CLI commands and pre-commit hook installer."""

from pathlib import Path
import os
import stat
import subprocess
import sys
import pytest
from typer.testing import CliRunner

from commitguard.cli import app
from commitguard.hook import get_hook_script, install_hook, find_git_dir, GitHookError

runner = CliRunner()


def test_cli_help():
    """commitguard --help outputs commands and options."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "init" in result.stdout
    assert "install" in result.stdout
    assert "check" in result.stdout


def test_cli_version():
    """commitguard --version outputs current version."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.stdout


def test_init_command_creates_starter_config(tmp_path, monkeypatch):
    """commitguard init generates .commitguard.yaml in the working directory."""
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["init"])
    assert result.exit_code == 0
    assert "Initialized starter configuration" in result.stdout
    target = tmp_path / ".commitguard.yaml"
    assert target.is_file()
    assert "severity_threshold: CRITICAL" in target.read_text(encoding="utf-8")


def test_init_fails_if_config_exists_without_force(tmp_path, monkeypatch):
    """commitguard init refuses to overwrite existing config without --force."""
    monkeypatch.chdir(tmp_path)
    target = tmp_path / ".commitguard.yaml"
    target.write_text("# existing", encoding="utf-8")

    result = runner.invoke(app, ["init"])
    assert result.exit_code == 1
    assert "already exists" in result.stdout
    assert "Use --force" in result.stdout
    assert target.read_text(encoding="utf-8") == "# existing"


def test_init_overwrites_with_force(tmp_path, monkeypatch):
    """commitguard init --force overwrites existing config."""
    monkeypatch.chdir(tmp_path)
    target = tmp_path / ".commitguard.yaml"
    target.write_text("# old content", encoding="utf-8")

    result = runner.invoke(app, ["init", "--force"])
    assert result.exit_code == 0
    assert "Initialized starter configuration" in result.stdout
    assert "severity_threshold: CRITICAL" in target.read_text(encoding="utf-8")


def test_init_custom_path(tmp_path, monkeypatch):
    """commitguard init --config custom.yaml writes to specified path."""
    monkeypatch.chdir(tmp_path)
    custom_target = tmp_path / "custom.yaml"
    result = runner.invoke(app, ["init", "--config", str(custom_target)])
    assert result.exit_code == 0
    assert custom_target.is_file()


def test_install_fails_outside_git_repo(tmp_path, monkeypatch):
    """commitguard install fails cleanly when run outside a git repository."""
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["install"])
    assert result.exit_code == 1
    assert "Not a git repository" in result.stdout


def test_install_succeeds_in_git_repo(tmp_path, monkeypatch):
    """commitguard install writes executable hook in .git/hooks/pre-commit."""
    monkeypatch.chdir(tmp_path)
    git_dir = tmp_path / ".git"
    git_dir.mkdir()

    result = runner.invoke(app, ["install"])
    assert result.exit_code == 0
    assert "Pre-commit hook installed successfully" in result.stdout

    hook_file = git_dir / "hooks" / "pre-commit"
    assert hook_file.is_file()
    content = hook_file.read_text(encoding="utf-8")
    assert "COMMITGUARD_BYPASS" in content
    assert "commitguard check" in content


def test_install_with_explicit_git_dir(tmp_path):
    """commitguard install --git-dir installs into specified git directory."""
    git_dir = tmp_path / "custom_repo" / ".git"
    git_dir.mkdir(parents=True)

    result = runner.invoke(app, ["install", "--git-dir", str(git_dir)])
    assert result.exit_code == 0
    hook_file = git_dir / "hooks" / "pre-commit"
    assert hook_file.is_file()


def test_check_bypass_flag():
    """commitguard check --bypass exits 0 immediately with notice."""
    result = runner.invoke(app, ["check", "--bypass"])
    assert result.exit_code == 0
    assert "Bypass active" in result.stdout


def test_check_bypass_env_var(monkeypatch):
    """commitguard check with COMMITGUARD_BYPASS=1 exits 0 immediately."""
    monkeypatch.setenv("COMMITGUARD_BYPASS", "1")
    result = runner.invoke(app, ["check"])
    assert result.exit_code == 0
    assert "Bypass active" in result.stdout


def test_check_fails_outside_git_repo_without_bypass(tmp_path, monkeypatch):
    """commitguard check outside a git repository fails with exit code 1."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
    result = runner.invoke(app, ["check"])
    assert result.exit_code == 1
    assert "Not a git repository" in result.stdout


def test_check_in_git_repo_succeeds(tmp_path, monkeypatch):
    """commitguard check inside a git repo with default config exits 0."""
    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)

    result = runner.invoke(app, ["check"])
    assert result.exit_code == 0
    assert "No staged changes detected. Nothing to review." in result.stdout
    assert "CommitGuard Passed" in result.stdout


def test_check_with_invalid_config_file_fails(tmp_path, monkeypatch):
    """commitguard check with an invalid configuration file fails with code 1."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".git").mkdir()
    monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)

    bad_config = tmp_path / "bad.yaml"
    bad_config.write_text("review:\n  severity_threshold: INVALID_SEVERITY\n", encoding="utf-8")

    result = runner.invoke(app, ["check", "--config", str(bad_config)])
    assert result.exit_code == 1
    assert "Configuration error" in result.stdout


def test_hook_script_contains_all_fallbacks():
    """get_hook_script returns a script checking bypass, PATH, venvs, and python launchers."""
    script = get_hook_script()
    assert "#!/bin/sh" in script
    assert "COMMITGUARD_BYPASS" in script
    assert "command -v commitguard" in script
    assert "./.venv/Scripts/commitguard.exe" in script
    assert "./.venv/bin/commitguard" in script
    assert "command -v py" in script
    assert "command -v python" in script
    assert "command -v python3" in script
    assert "git commit --no-verify" in script


def test_module_execution_help():
    """python -m commitguard --help runs CLI entrypoint cleanly."""
    proc = subprocess.run(
        [sys.executable, "-m", "commitguard", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "init" in proc.stdout
    assert "install" in proc.stdout
    assert "check" in proc.stdout


def test_module_execution_check_bypass():
    """python -m commitguard check --bypass exits 0 with bypass notice."""
    proc = subprocess.run(
        [sys.executable, "-m", "commitguard", "check", "--bypass"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "Bypass active" in proc.stdout


def test_init_creates_nested_parent_directories(tmp_path, monkeypatch):
    """commitguard init --config nested/dir/config.yaml creates missing parent directories."""
    monkeypatch.chdir(tmp_path)
    nested_target = tmp_path / "nested" / "dir" / "config.yaml"
    result = runner.invoke(app, ["init", "--config", str(nested_target)])
    assert result.exit_code == 0
    assert nested_target.is_file()


def test_init_handles_os_error_cleanly(tmp_path, monkeypatch):
    """commitguard init --force on an existing directory exits 1 cleanly instead of traceback."""
    monkeypatch.chdir(tmp_path)
    dir_target = tmp_path / "existing_dir"
    dir_target.mkdir()
    result = runner.invoke(app, ["init", "--config", str(dir_target), "--force"])
    assert result.exit_code == 1
    assert "Error:" in result.stdout


def test_find_git_dir_rejects_empty_and_missing_gitdir_files(tmp_path):
    """find_git_dir returns None for .git files with empty or nonexistent gitdir targets."""
    empty_repo = tmp_path / "empty_gitdir"
    empty_repo.mkdir()
    (empty_repo / ".git").write_text("gitdir:   \n", encoding="utf-8")
    assert find_git_dir(empty_repo) is None

    missing_repo = tmp_path / "missing_gitdir"
    missing_repo.mkdir()
    (missing_repo / ".git").write_text("gitdir: ./does_not_exist\n", encoding="utf-8")
    assert find_git_dir(missing_repo) is None


def test_install_hook_rejects_plain_non_git_directory(tmp_path):
    """install_hook rejects a plain directory without .git or git metadata."""
    plain_dir = tmp_path / "plain_dir"
    plain_dir.mkdir()
    with pytest.raises(GitHookError, match="Not a git repository"):
        install_hook(git_dir=plain_dir)


def test_install_hook_handles_permission_error_as_git_hook_error(tmp_path):
    """install_hook wraps OSError/PermissionError as GitHookError."""
    git_dir = tmp_path / ".git"
    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(parents=True)
    hook_file = hooks_dir / "pre-commit"
    hook_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    hook_file.chmod(stat.S_IREAD)
    try:
        with pytest.raises(GitHookError, match="Failed to install pre-commit hook"):
            install_hook(git_dir=git_dir)
    finally:
        hook_file.chmod(stat.S_IWRITE | stat.S_IREAD)


def test_check_loads_repo_root_config_from_subdirectory(tmp_path, monkeypatch):
    """commitguard check discovers .commitguard.yaml at repo root when invoked from a subdir."""
    (tmp_path / ".git").mkdir()
    (tmp_path / ".commitguard.yaml").write_text(
        "review:\n  severity_threshold: INVALID_FROM_ROOT\n",
        encoding="utf-8",
    )
    subdir = tmp_path / "pkg" / "sub"
    subdir.mkdir(parents=True)
    monkeypatch.chdir(subdir)
    monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)

    result = runner.invoke(app, ["check"])
    assert result.exit_code == 1
    assert "Configuration error" in result.stdout


def test_check_blocks_when_secret_staged(tmp_path, monkeypatch):
    """commitguard check blocks with exit 1, file, line, and masked preview when a secret is staged."""
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)

    secret_file = tmp_path / "src" / "creds.py"
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    secret_file.write_text('# line 1\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n', encoding="utf-8")
    subprocess.run(["git", "add", "src/creds.py"], cwd=tmp_path, check=True, capture_output=True)

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)

    result = runner.invoke(app, ["check"])
    assert result.exit_code == 1
    assert "src/creds.py" in result.stdout
    assert "2" in result.stdout
    assert "AKIA...MPLE" in result.stdout
    assert "AKIAIOSFODNN7EXAMPLE" not in result.stdout


def test_check_passes_when_clean_code_staged(tmp_path, monkeypatch):
    """commitguard check exits 0 and renders pass panel when staged code contains no secrets."""
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)

    clean_file = tmp_path / "app.py"
    clean_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True)

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)

    result = runner.invoke(app, ["check"])
    assert result.exit_code == 0
    assert "CommitGuard Passed" in result.stdout
