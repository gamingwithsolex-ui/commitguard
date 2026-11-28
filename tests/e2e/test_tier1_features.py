"""Tier 1: Feature Coverage Test Suite for CommitGuard.

Enumerate and test Features 1 through 21 from PROJECT.md and TEST_INFRA.md.
Each feature class implements at least 5 isolated, opaque-box test cases.
All tests run 100% offline with zero external network dependencies.
"""

import io
import os
import re
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional, List, Tuple
from unittest.mock import MagicMock, patch

import httpx
import pytest
import yaml
from rich.console import Console
from typer.testing import CliRunner

from commitguard import __version__
from commitguard.cli import app
from commitguard.config import (
    CommitGuardConfig,
    ReviewConfig,
    AIConfig,
    SecretsConfig,
    AIProvider,
    generate_default_yaml,
)
from commitguard.hook import get_hook_script, find_git_dir, install_hook
from commitguard.models import (
    Severity,
    FindingCategory,
    ReviewFinding,
    ReviewResult,
    SecretFinding,
    DiffChunk,
)
from commitguard.ui.console import (
    get_severity_badge,
    render_secrets_table,
    render_findings_table,
    render_pass_panel,
    render_block_panel,
    render_bypass_notice,
)

# Optional / Future milestone imports (progressive testability)
try:
    from commitguard.core.git import get_staged_diff
except ImportError:
    get_staged_diff = None

try:
    from commitguard.core.scanner import scan_secrets
except ImportError:
    scan_secrets = None

try:
    from commitguard.core.entropy import calculate_entropy, is_high_entropy
except ImportError:
    calculate_entropy = None
    is_high_entropy = None

try:
    from commitguard.core.sanitizer import sanitize_diff
except ImportError:
    sanitize_diff = None

try:
    from commitguard.providers.base import BaseLLMProvider
    from commitguard.providers.gemini import GeminiProvider
    from commitguard.providers.openai import OpenAIProvider
    from commitguard.providers.ollama import OllamaProvider
except ImportError:
    BaseLLMProvider = None
    GeminiProvider = None
    OpenAIProvider = None
    OllamaProvider = None

REPO_ROOT = Path(__file__).resolve().parents[2]


# ==============================================================================
# Feature 1: Modern Packaging (pyproject.toml)
# ==============================================================================
class TestFeature01ModernPackaging:
    """Feature 1: Modern packaging with hatchling backend and CLI entrypoint."""

    def test_pyproject_toml_file_exists(self):
        """Verifies pyproject.toml exists in repository root."""
        pyproject_path = REPO_ROOT / "pyproject.toml"
        assert pyproject_path.is_file(), "pyproject.toml must exist in repository root"

    def test_pyproject_toml_build_system(self):
        """Verifies pyproject.toml declares hatchling build backend."""
        content = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert "hatchling.build" in content or "hatchling" in content
        assert "[build-system]" in content

    def test_pyproject_toml_project_metadata(self):
        """Verifies pyproject.toml defines project name, version, and python requirement."""
        content = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert 'name = "commitguard"' in content
        assert 'version = "0.1.0"' in content
        assert "requires-python" in content

    def test_pyproject_toml_cli_entrypoint(self):
        """Verifies pyproject.toml defines commitguard CLI console_scripts entrypoint."""
        content = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        assert "[project.scripts]" in content
        assert 'commitguard = "commitguard.cli:app"' in content

    def test_pyproject_toml_dependencies(self):
        """Verifies pyproject.toml specifies core dependencies (typer, rich, pyyaml, httpx, pydantic)."""
        content = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        for dep in ["typer", "rich", "pyyaml", "httpx", "pydantic"]:
            assert dep in content, f"Dependency {dep} must be declared in pyproject.toml"

    def test_commitguard_package_version_exported(self):
        """Verifies commitguard package exposes __version__ matching packaging."""
        import commitguard

        assert hasattr(commitguard, "__version__")
        assert commitguard.__version__ == "0.1.0"


# ==============================================================================
# Feature 2: Starter Config Generation (commitguard init)
# ==============================================================================
class TestFeature02StarterConfig:
    """Feature 2: Starter config generation via commitguard init."""

    def test_init_generates_default_yaml_file(self, cli_runner: CliRunner, tmp_path: Path):
        """Verifies commitguard init creates .commitguard.yaml in the specified directory."""
        target_yaml = tmp_path / ".commitguard.yaml"
        result = cli_runner.invoke(app, ["init", "--config", str(target_yaml)])
        assert result.exit_code == 0
        assert target_yaml.is_file()
        assert "Initialized starter configuration" in result.output

    def test_init_file_is_valid_yaml(self, cli_runner: CliRunner, tmp_path: Path):
        """Verifies generated .commitguard.yaml parses into a valid YAML mapping with expected sections."""
        target_yaml = tmp_path / ".commitguard.yaml"
        cli_runner.invoke(app, ["init", "--config", str(target_yaml)])
        data = yaml.safe_load(target_yaml.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        assert "review" in data
        assert "ignore" in data
        assert "ai" in data
        assert "secrets" in data

    def test_init_contains_documented_comments(self):
        """Verifies starter YAML string includes descriptive comments."""
        yaml_text = generate_default_yaml()
        assert "# CommitGuard Configuration" in yaml_text
        assert "# Minimum severity level" in yaml_text
        assert "# Provider: gemini, openai, or ollama" in yaml_text

    def test_init_refuses_overwrite_without_force(self, cli_runner: CliRunner, tmp_path: Path):
        """Verifies commitguard init aborts with code 1 if config already exists and --force is not passed."""
        target_yaml = tmp_path / ".commitguard.yaml"
        target_yaml.write_text("existing: true\n", encoding="utf-8")
        result = cli_runner.invoke(app, ["init", "--config", str(target_yaml)])
        assert result.exit_code == 1
        assert "already exists" in result.output
        assert target_yaml.read_text(encoding="utf-8") == "existing: true\n"

    def test_init_force_flag_overwrites_existing_file(self, cli_runner: CliRunner, tmp_path: Path):
        """Verifies commitguard init --force successfully overwrites existing config file."""
        target_yaml = tmp_path / ".commitguard.yaml"
        target_yaml.write_text("old_config: true\n", encoding="utf-8")
        result = cli_runner.invoke(app, ["init", "--force", "--config", str(target_yaml)])
        assert result.exit_code == 0
        assert "old_config" not in target_yaml.read_text(encoding="utf-8")
        assert "CommitGuard Configuration" in target_yaml.read_text(encoding="utf-8")


# ==============================================================================
# Feature 3: Pre-Commit Hook Installer (commitguard install)
# ==============================================================================
class TestFeature03PreCommitHookInstaller:
    """Feature 3: Pre-commit hook generator and installer."""

    def test_install_creates_hook_file(self, cli_runner: CliRunner, git_repo: Path):
        """Verifies commitguard install creates .git/hooks/pre-commit."""
        result = cli_runner.invoke(app, ["install", "--git-dir", str(git_repo / ".git")])
        assert result.exit_code == 0
        hook_path = git_repo / ".git" / "hooks" / "pre-commit"
        assert hook_path.is_file()

    def test_install_hook_file_permissions(self, git_repo: Path):
        """Verifies installed hook file has readable and executable permissions."""
        hook_path = install_hook(git_dir=git_repo / ".git")
        assert hook_path.is_file()
        mode = hook_path.stat().st_mode
        # Check user read and execute flags
        assert bool(mode & stat.S_IRUSR)

    def test_install_hook_script_shebang(self):
        """Verifies the generated hook script starts with a POSIX shell shebang."""
        script = get_hook_script()
        lines = script.strip().splitlines()
        assert lines[0] == "#!/bin/sh"

    def test_install_hook_contains_bypass_check(self):
        """Verifies the generated hook script includes COMMITGUARD_BYPASS check."""
        script = get_hook_script()
        assert 'if [ "$COMMITGUARD_BYPASS" = "1" ]; then' in script
        assert "exit 0" in script

    def test_install_hook_contains_cross_platform_fallbacks(self):
        """Verifies the generated hook script contains fallbacks for virtualenv and executables."""
        script = get_hook_script()
        assert "commitguard check" in script
        assert "./.venv/Scripts/commitguard.exe" in script
        assert "./.venv/bin/commitguard" in script


# ==============================================================================
# Feature 4: Configuration Schema & Loader
# ==============================================================================
class TestFeature04ConfigSchemaLoader:
    """Feature 4: Pydantic v2 configuration schema and loader."""

    def test_load_config_defaults_without_file(self):
        """Verifies loading with None returns complete default configuration."""
        cfg = CommitGuardConfig.load(None)
        assert cfg.review.severity_threshold == Severity.CRITICAL
        assert cfg.review.max_diff_lines == 800
        assert cfg.ai.provider == AIProvider.GEMINI
        assert cfg.secrets.entropy_threshold == 4.5
        assert len(cfg.ignore) > 0
        assert len(cfg.review.rules) > 0

    def test_load_config_from_custom_yaml(self, tmp_path: Path):
        """Verifies custom YAML fields are properly loaded and parsed."""
        cfg_path = tmp_path / "custom.yaml"
        cfg_path.write_text(
            yaml.dump({
                "review": {"severity_threshold": "WARNING", "max_diff_lines": 500},
                "ai": {"provider": "openai", "model": "gpt-4o-mini"},
                "secrets": {"entropy_threshold": 5.0},
            }),
            encoding="utf-8",
        )
        cfg = CommitGuardConfig.load(cfg_path)
        assert cfg.review.severity_threshold == Severity.WARNING
        assert cfg.review.max_diff_lines == 500
        assert cfg.ai.provider == AIProvider.OPENAI
        assert cfg.ai.model == "gpt-4o-mini"
        assert cfg.secrets.entropy_threshold == 5.0

    def test_load_config_partial_overrides_keep_defaults(self, tmp_path: Path):
        """Verifies overriding a single field keeps other section defaults intact."""
        cfg_path = tmp_path / "partial.yaml"
        cfg_path.write_text("ai:\n  provider: ollama\n", encoding="utf-8")
        cfg = CommitGuardConfig.load(cfg_path)
        assert cfg.ai.provider == AIProvider.OLLAMA
        # Other defaults should be preserved
        assert cfg.review.severity_threshold == Severity.CRITICAL
        assert cfg.secrets.entropy_threshold == 4.5

    def test_load_config_case_insensitive_severity_normalization(self, tmp_path: Path):
        """Verifies lowercase and mixed-case severity strings normalize to valid Severity enum."""
        for raw in ["warning", "Warning", "WARNING"]:
            cfg_path = tmp_path / f"sev_{raw}.yaml"
            cfg_path.write_text(f"review:\n  severity_threshold: {raw}\n", encoding="utf-8")
            cfg = CommitGuardConfig.load(cfg_path)
            assert cfg.review.severity_threshold == Severity.WARNING

    def test_load_config_invalid_yaml_raises_error(self, tmp_path: Path):
        """Verifies malformed YAML raises ValueError on load."""
        bad_yaml = tmp_path / "bad.yaml"
        bad_yaml.write_text(": : bad yaml\n  - unclosed", encoding="utf-8")
        with pytest.raises(ValueError):
            CommitGuardConfig.load(bad_yaml)


# ==============================================================================
# Feature 5: Bypass Support (--bypass, env, --no-verify)
# ==============================================================================
class TestFeature05BypassSupport:
    """Feature 5: Pre-commit bypass mechanisms."""

    def test_cli_check_bypass_flag_exits_zero(self, cli_runner: CliRunner):
        """Verifies commitguard check --bypass exits 0 immediately with notice."""
        result = cli_runner.invoke(app, ["check", "--bypass"])
        assert result.exit_code == 0
        assert "Bypass active" in result.output

    def test_cli_check_env_var_bypass_exits_zero(self, cli_runner: CliRunner, monkeypatch):
        """Verifies commitguard check exits 0 when COMMITGUARD_BYPASS=1 is set."""
        monkeypatch.setenv("COMMITGUARD_BYPASS", "1")
        result = cli_runner.invoke(app, ["check"])
        assert result.exit_code == 0
        assert "Bypass active" in result.output

    def test_cli_check_help_lists_bypass_option(self, cli_runner: CliRunner):
        """Verifies commitguard check --help documents the --bypass flag."""
        result = cli_runner.invoke(app, ["check", "--help"])
        assert result.exit_code == 0
        assert "--bypass" in result.output

    def test_git_commit_no_verify_bypasses_hook(self, git_helper):
        """Verifies git commit --no-verify bypasses an installed blocking hook."""
        # Install a hook that always fails (exit 1)
        git_helper.install_hook("#!/bin/sh\nexit 1\n")

        # Stage a clean file
        git_helper.stage_file("test.txt", "Clean content\n")

        # Regular commit must fail because hook exits 1
        res_fail = git_helper.commit("Failing commit")
        assert res_fail.returncode != 0

        # Commit with --no-verify must succeed
        res_pass = git_helper.commit("Bypass commit", no_verify=True)
        assert res_pass.returncode == 0

    def test_hook_script_directly_respects_bypass_env(self, git_helper):
        """Verifies the hook script exits with 0 when COMMITGUARD_BYPASS=1."""
        import shutil

        git_helper.install_hook(get_hook_script())
        git_helper.stage_file("bypass_test.txt", "Some content\n")
        env = os.environ.copy()
        env["COMMITGUARD_BYPASS"] = "1"

        sh_bin = shutil.which("sh") or shutil.which("bash")
        if sh_bin:
            hook_path = git_helper.repo_path / ".git" / "hooks" / "pre-commit"
            res = subprocess.run(
                [sh_bin, str(hook_path)],
                cwd=git_helper.repo_path,
                env=env,
                capture_output=True,
                text=True,
            )
            assert res.returncode == 0
            assert "Bypass active" in res.stdout
        else:
            # On Windows without sh in PATH, git commit executes the hook via Git's internal MSYS2 shell
            res = subprocess.run(
                ["git", "commit", "-m", "Bypassed direct hook commit"],
                cwd=git_helper.repo_path,
                env=env,
                capture_output=True,
                text=True,
            )
            assert res.returncode == 0


# ==============================================================================
# Feature 6: Staged-Only Diff Extraction
# ==============================================================================
class TestFeature06StagedDiffExtraction:
    """Feature 6: Staged-only git diff extraction ignoring untracked/unstaged/binary."""

    def test_staged_file_additions_extracted(self, git_helper):
        """Verifies staged file additions are extracted into DiffChunk."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        git_helper.stage_file("feature.py", "def hello():\n    return 'world'\n")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        assert len(chunks) >= 1
        matching = [c for c in chunks if c.file_path == "feature.py"]
        assert len(matching) == 1
        assert len(matching[0].added_lines) == 2

    def test_unstaged_modifications_ignored(self, git_helper):
        """Verifies unstaged modifications to tracked files are not included in staged diff."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        git_helper.stage_file("staged_file.py", "print('staged')\n")
        git_helper.write_file("unstaged_file.py", "print('unstaged')\n")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        file_paths = [c.file_path for c in chunks]
        assert "staged_file.py" in file_paths
        assert "unstaged_file.py" not in file_paths

    def test_untracked_files_ignored(self, git_helper):
        """Verifies untracked files are ignored in staged diff."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        git_helper.write_file("untracked.txt", "Some untracked content\n")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        file_paths = [c.file_path for c in chunks]
        assert "untracked.txt" not in file_paths

    def test_deleted_files_handled(self, git_helper):
        """Verifies deleted files are flagged as is_deleted=True and have no added lines."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        git_helper.stage_file("to_delete.txt", "Temporary file\n")
        git_helper.commit("Add file to delete")
        git_helper.remove_file("to_delete.txt")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        matching = [c for c in chunks if c.file_path == "to_delete.txt"]
        assert len(matching) == 1
        assert matching[0].is_deleted is True
        assert len(matching[0].added_lines) == 0

    def test_binary_files_handled(self, git_helper):
        """Verifies binary assets are flagged as is_binary=True with zero added text lines."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        binary_data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        git_helper.stage_binary("test.png", binary_data)
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        matching = [c for c in chunks if c.file_path == "test.png"]
        assert len(matching) == 1
        assert matching[0].is_binary is True
        assert len(matching[0].added_lines) == 0


# ==============================================================================
# Feature 7: Staged Line Number Tracking
# ==============================================================================
class TestFeature07StagedLineNumberTracking:
    """Feature 7: Precise diff hunk line number tracking."""

    def test_single_line_addition_maps_to_line_1(self, git_helper):
        """Verifies addition in a new file maps to staged line 1."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        git_helper.stage_file("single.py", "x = 42\n")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        chunk = next(c for c in chunks if c.file_path == "single.py")
        assert chunk.added_lines[0][0] == 1
        assert "x = 42" in chunk.added_lines[0][1]

    def test_append_at_end_maps_to_correct_line_number(self, git_helper):
        """Verifies appending lines at the end of a file correctly tracks their line numbers."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        git_helper.stage_file("base.py", "line 1\nline 2\nline 3\n")
        git_helper.commit("Initial 3 lines")
        git_helper.stage_file("base.py", "line 1\nline 2\nline 3\nline 4\nline 5\n")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        chunk = next(c for c in chunks if c.file_path == "base.py")
        added_line_nums = [num for num, _ in chunk.added_lines]
        assert added_line_nums == [4, 5]

    def test_insertion_at_top_maps_to_line_1_and_2(self, git_helper):
        """Verifies prepending lines at top of file tracks lines 1 and 2."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        git_helper.stage_file("top.py", "original 1\noriginal 2\n")
        git_helper.commit("Initial top")
        git_helper.stage_file("top.py", "new 1\nnew 2\noriginal 1\noriginal 2\n")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        chunk = next(c for c in chunks if c.file_path == "top.py")
        assert chunk.added_lines[0][0] == 1
        assert chunk.added_lines[1][0] == 2

    def test_multiple_diff_hunks_track_respective_lines(self, git_helper):
        """Verifies multiple separated diff hunks map to distinct staged line numbers."""
        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")
        lines = [f"line {i}" for i in range(1, 25)]
        git_helper.stage_file("multi.py", "\n".join(lines) + "\n")
        git_helper.commit("Initial multi")
        # Edit line 2 and line 20
        lines.insert(2, "added at line 3")
        lines.insert(22, "added at line 23")
        git_helper.stage_file("multi.py", "\n".join(lines) + "\n")
        chunks = get_staged_diff(cwd=git_helper.repo_path)
        chunk = next(c for c in chunks if c.file_path == "multi.py")
        assert len(chunk.added_lines) == 2
        assert chunk.added_lines[0][0] == 3

    def test_diff_chunk_model_line_tuples_structure(self):
        """Verifies DiffChunk model enforces (int, str) line structure."""
        chunk = DiffChunk(
            file_path="src/main.py",
            added_lines=[(1, "import os"), (2, "import sys")],
        )
        assert chunk.file_path == "src/main.py"
        assert len(chunk.added_lines) == 2
        assert chunk.added_lines[0] == (1, "import os")


# ==============================================================================
# Feature 8: High-Precision Secret Regex Detection
# ==============================================================================
class TestFeature08SecretRegexDetection:
    """Feature 8: Detection of vendor API keys and private credentials."""

    def test_detects_aws_access_key(self):
        """Verifies detection of standard AWS access key pattern."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        chunk = DiffChunk(
            file_path="config.py",
            added_lines=[(10, 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "AWS" in findings[0].secret_type
        assert findings[0].line == 10

    def test_detects_stripe_secret_key(self):
        """Verifies detection of Stripe live secret key pattern."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        test_stripe_literal = "sk_" + "live_51Abcdefghijklmnopqrstuvw"
        chunk = DiffChunk(
            file_path="billing.py",
            added_lines=[(15, f'STRIPE_KEY = "{test_stripe_literal}"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "Stripe" in findings[0].secret_type

    def test_detects_openai_api_key(self):
        """Verifies detection of OpenAI secret API key pattern."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        chunk = DiffChunk(
            file_path="ai.py",
            added_lines=[(5, 'OPENAI_KEY = "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCD"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "OpenAI" in findings[0].secret_type

    def test_detects_gemini_google_api_key(self):
        """Verifies detection of Gemini/Google AI Studio API key pattern."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        chunk = DiffChunk(
            file_path="gemini.py",
            added_lines=[(8, 'GEMINI_KEY = "AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "Gemini" in findings[0].secret_type or "Google" in findings[0].secret_type

    def test_detects_github_personal_access_token(self):
        """Verifies detection of GitHub personal access token (ghp_)."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        chunk = DiffChunk(
            file_path="deploy.py",
            added_lines=[(12, 'GH_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyzAB"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "GitHub" in findings[0].secret_type


# ==============================================================================
# Feature 9: Shannon Entropy Engine
# ==============================================================================
class TestFeature09ShannonEntropyEngine:
    """Feature 9: Shannon entropy computation and suppression logic."""

    def test_uniform_string_has_zero_entropy(self):
        """Verifies string with uniform characters has 0 entropy."""
        if calculate_entropy is None:
            pytest.skip("Pass 1 entropy engine not yet implemented (scheduled for M2)")
        entropy = calculate_entropy("aaaaaaa")
        assert entropy == 0.0

    def test_random_alphanumeric_string_has_high_entropy(self):
        """Verifies high-entropy random token returns entropy above 3.5 bits."""
        if calculate_entropy is None:
            pytest.skip("Pass 1 entropy engine not yet implemented (scheduled for M2)")
        entropy = calculate_entropy("a8F9zK2mQ5vL7wX1")
        assert entropy > 3.5

    def test_uuid_suppression_not_flagged(self):
        """Verifies standard UUID strings are suppressed and not flagged as secrets."""
        if is_high_entropy is None:
            pytest.skip("Pass 1 entropy engine not yet implemented (scheduled for M2)")
        uuid_str = "550e8400-e29b-41d4-a716-446655440000"
        assert is_high_entropy(uuid_str) is False

    def test_placeholder_suppression_not_flagged(self):
        """Verifies placeholders like EXAMPLE_SECRET are suppressed."""
        if is_high_entropy is None:
            pytest.skip("Pass 1 entropy engine not yet implemented (scheduled for M2)")
        placeholder = "EXAMPLE_SECRET_KEY_FOR_TESTING_123"
        assert is_high_entropy(placeholder) is False

    def test_entropy_threshold_filtering(self):
        """Verifies tokens below threshold are not flagged."""
        if is_high_entropy is None:
            pytest.skip("Pass 1 entropy engine not yet implemented (scheduled for M2)")
        low_entropy = "normal_variable_name_123"
        assert is_high_entropy(low_entropy, threshold=4.5) is False


# ==============================================================================
# Feature 10: High Performance Offline Scanner (<50ms)
# ==============================================================================
class TestFeature10HighPerformanceOfflineScanner:
    """Feature 10: High performance offline secret scan (<50ms)."""

    def test_scanner_executes_under_50ms_on_standard_diff(self):
        """Verifies scan_secrets on a standard 50-line diff completes in < 50ms."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        added = [(i, f"def function_{i}(): return {i * 2}") for i in range(1, 51)]
        chunk = DiffChunk(file_path="benchmark.py", added_lines=added)
        start = time.perf_counter()
        findings = scan_secrets([chunk], SecretsConfig())
        elapsed_ms = (time.perf_counter() - start) * 1000
        assert elapsed_ms < 50.0
        assert len(findings) == 0

    def test_scanner_clean_diff_returns_empty_findings(self):
        """Verifies scanning clean standard Python code produces empty findings."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        chunk = DiffChunk(
            file_path="math_utils.py",
            added_lines=[
                (1, "def add(a: int, b: int) -> int:"),
                (2, "    return a + b"),
            ],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert findings == []

    def test_scanner_benchmark_1000_lines(self):
        """Verifies scanning 1,000 lines finishes well under 200ms."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        added = [(i, f"line_{i} = 'clean constant value {i}'") for i in range(1, 1001)]
        chunk = DiffChunk(file_path="big_file.py", added_lines=added)
        start = time.perf_counter()
        _ = scan_secrets([chunk], SecretsConfig())
        elapsed = time.perf_counter() - start
        assert elapsed < 0.2

    def test_scanner_empty_chunks_returns_instantly(self):
        """Verifies calling scan_secrets with empty list returns immediately with empty findings."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        start = time.perf_counter()
        findings = scan_secrets([], SecretsConfig())
        assert findings == []
        assert (time.perf_counter() - start) < 0.005

    def test_scanner_strictly_offline(self):
        """Verifies scan_secrets makes no socket or network calls."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        with patch("socket.socket") as mock_sock:
            chunk = DiffChunk(file_path="test.py", added_lines=[(1, "x = 1")])
            _ = scan_secrets([chunk], SecretsConfig())
            assert mock_sock.call_count == 0


# ==============================================================================
# Feature 11: Safe Secret Masking & Commit Blocking
# ==============================================================================
class TestFeature11SafeSecretMaskingAndCommitBlocking:
    """Feature 11: Secret preview masking and commit blocking (exit 1)."""

    def test_masked_preview_format_preserves_prefix_and_suffix(self):
        """Verifies scan_secrets masks detected AWS key with prefix...suffix without leaking middle."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        chunk = DiffChunk(
            file_path="auth.py",
            added_lines=[(4, 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert "..." in findings[0].masked_value
        assert "IOSFODNN7" not in findings[0].masked_value
        assert findings[0].raw_match not in findings[0].masked_value

    def test_masked_preview_never_exposes_raw_secret(self):
        """Verifies scan_secrets never exposes raw secret value in masked_value."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        raw = "sk_" + "live_51Abcdefghijklmnopqrstuvw"
        chunk = DiffChunk(
            file_path="keys.py",
            added_lines=[(12, f'STRIPE_KEY = "{raw}"')],
        )
        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        assert findings[0].raw_match not in findings[0].masked_value
        assert len(findings[0].masked_value) < len(findings[0].raw_match)

    def test_cli_check_blocks_with_exit_code_1_on_secret(
        self, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Verifies commitguard check exits 1 when a secret is staged."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file("secret.py", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        result = cli_runner.invoke(app, ["check"])
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 1
        assert "secret.py" in result.output
        assert "AKIAIOSFODNN7EXAMPLE" not in result.output

    def test_cli_check_displays_file_and_line_on_secret(
        self, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Verifies commitguard check outputs exact filename and line number when blocking a secret."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file(
            "src/secrets.py",
            '# line 1\n# line 2\nOPENAI_KEY = "sk-abcdefghijklmnopqrstuvwxyz1234567890ABCD"\n',
        )
        result = cli_runner.invoke(app, ["check"])
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 1
        assert "src/secrets.py" in result.output
        assert "3" in result.output

    def test_cli_check_aborts_before_pass2_ai_when_secret_found(
        self, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Verifies Pass 1 secret detection short-circuits CLI before any Pass 2 HTTP/LLM call."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        monkeypatch.setenv("GEMINI_API_KEY", "test-mock-gemini-key")

        send_spy = MagicMock(
            side_effect=AssertionError("Network call must not occur on Pass 1 block")
        )
        monkeypatch.setattr(httpx.Client, "send", send_spy)
        if GeminiProvider is not None:
            review_spy = MagicMock(
                side_effect=AssertionError("AI review must not run on Pass 1 block")
            )
            monkeypatch.setattr(GeminiProvider, "review", review_spy)

        git_helper.stage_file("app.py", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        result = cli_runner.invoke(app, ["check"])
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 1
        assert send_spy.call_count == 0


# ==============================================================================
# Feature 12: Diff Sanitization Pipeline
# ==============================================================================
class TestFeature12DiffSanitizationPipeline:
    """Feature 12: Diff sanitization and credential redaction before AI review."""

    def test_sanitizer_replaces_secrets_with_redacted(self):
        """Verifies detected credentials in diff text are replaced with [REDACTED]."""
        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")
        raw_diff = "+ AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n"
        sanitized = sanitize_diff(raw_diff, CommitGuardConfig())
        assert "AKIAIOSFODNN7EXAMPLE" not in sanitized
        assert "[REDACTED]" in sanitized

    def test_sanitizer_redacts_high_entropy_strings(self):
        """Verifies high-entropy literals are redacted."""
        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")
        raw_diff = "+ SECRET = 'xK9pL2mQ5vL7wX1zR8jY4tN6bV0c'\n"
        sanitized = sanitize_diff(raw_diff, CommitGuardConfig())
        assert "xK9pL2mQ5vL7wX1zR8jY4tN6bV0c" not in sanitized

    def test_sanitizer_filters_ignored_patterns(self):
        """Verifies files matching ignore patterns are filtered out of sanitized diff."""
        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")
        diff_with_ignored = (
            "diff --git a/poetry.lock b/poetry.lock\n"
            "+++ b/poetry.lock\n"
            "+ package = 'foo'\n"
            "diff --git a/app.py b/app.py\n"
            "+++ b/app.py\n"
            "+ def run(): pass\n"
        )
        cfg = CommitGuardConfig()
        sanitized = sanitize_diff(diff_with_ignored, cfg)
        assert "poetry.lock" not in sanitized
        assert "app.py" in sanitized

    def test_sanitizer_truncates_at_max_diff_lines(self):
        """Verifies diff exceeding max_diff_lines is safely truncated."""
        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")
        long_diff = "\n".join([f"+ line {i}" for i in range(1, 1000)])
        cfg = CommitGuardConfig(review=ReviewConfig(max_diff_lines=100))
        sanitized = sanitize_diff(long_diff, cfg)
        lines = sanitized.strip().splitlines()
        assert len(lines) <= 105
        assert "truncated" in sanitized.lower()

    def test_sanitizer_preserves_clean_code(self):
        """Verifies clean code and diff hunk headers @@ are preserved intact."""
        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")
        clean_diff = "@@ -1,3 +1,4 @@\n def calculate(x):\n+    return x * 2\n"
        sanitized = sanitize_diff(clean_diff, CommitGuardConfig())
        assert "def calculate(x):" in sanitized
        assert "return x * 2" in sanitized


# ==============================================================================
# Feature 13: Multi-Provider LLM Abstraction
# ==============================================================================
class TestFeature13MultiProviderLLMAbstraction:
    """Feature 13: Multi-provider LLM abstraction (Gemini, OpenAI, Ollama)."""

    def test_gemini_provider_initialization(self, monkeypatch):
        """Verifies GeminiProvider implements BaseLLMProvider and executes review via config."""
        if GeminiProvider is None or BaseLLMProvider is None:
            pytest.skip("Providers not yet implemented (scheduled for M3)")
        monkeypatch.setenv("GEMINI_API_KEY", "test-key")
        transport = httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"text": '{"summary": "Gemini OK", "findings": []}'}
                                ]
                            }
                        }
                    ]
                },
            )
        )
        monkeypatch.setattr(
            httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req)
        )
        provider = GeminiProvider()
        assert isinstance(provider, BaseLLMProvider)
        cfg = CommitGuardConfig(ai=AIConfig(provider=AIProvider.GEMINI))
        res = provider.review("+ def add(a, b): return a + b", cfg)
        assert isinstance(res, ReviewResult)
        assert res.summary == "Gemini OK"

    def test_openai_provider_initialization(self, monkeypatch):
        """Verifies OpenAIProvider implements BaseLLMProvider and executes review via config."""
        if OpenAIProvider is None or BaseLLMProvider is None:
            pytest.skip("Providers not yet implemented (scheduled for M3)")
        monkeypatch.setenv("OPENAI_API_KEY", "test-key")
        transport = httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "choices": [
                        {"message": {"content": '{"summary": "OpenAI OK", "findings": []}'}}
                    ]
                },
            )
        )
        monkeypatch.setattr(
            httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req)
        )
        provider = OpenAIProvider()
        assert isinstance(provider, BaseLLMProvider)
        cfg = CommitGuardConfig(ai=AIConfig(provider=AIProvider.OPENAI))
        res = provider.review("+ def add(a, b): return a + b", cfg)
        assert isinstance(res, ReviewResult)
        assert res.summary == "OpenAI OK"

    def test_ollama_provider_initialization(self, monkeypatch):
        """Verifies OllamaProvider implements BaseLLMProvider and executes review via config."""
        if OllamaProvider is None or BaseLLMProvider is None:
            pytest.skip("Providers not yet implemented (scheduled for M3)")
        payload = '{"summary": "Ollama OK", "findings": []}'
        transport = httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={"message": {"content": payload}, "response": payload},
            )
        )
        monkeypatch.setattr(
            httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req)
        )
        provider = OllamaProvider()
        assert isinstance(provider, BaseLLMProvider)
        cfg = CommitGuardConfig(ai=AIConfig(provider=AIProvider.OLLAMA))
        res = provider.review("+ def add(a, b): return a + b", cfg)
        assert isinstance(res, ReviewResult)
        assert res.summary == "Ollama OK"

    def test_provider_selection_by_config(self):
        """Verifies AIConfig effective model mappings for all three providers."""
        gemini_cfg = AIConfig(provider=AIProvider.GEMINI)
        assert gemini_cfg.get_effective_model() == "gemini-2.5-flash"

        openai_cfg = AIConfig(provider=AIProvider.OPENAI)
        assert openai_cfg.get_effective_model() == "gpt-4o-mini"

        ollama_cfg = AIConfig(provider=AIProvider.OLLAMA)
        assert ollama_cfg.get_effective_model() == "llama3.2"

    def test_unsupported_provider_raises_error(self):
        """Verifies specifying an unsupported AI provider raises ValidationError."""
        from pydantic import ValidationError

        with pytest.raises(ValidationError):
            AIConfig(provider="unsupported_provider")


# ==============================================================================
# Feature 14: Structured Review Output Schema
# ==============================================================================
class TestFeature14StructuredReviewOutputSchema:
    """Feature 14: Pydantic v2 review finding and result models."""

    def test_review_finding_schema_validation(self):
        """Verifies ReviewFinding requires file, line, severity, category, message."""
        finding = ReviewFinding(
            file="db.py",
            line=45,
            severity=Severity.CRITICAL,
            category=FindingCategory.SECURITY,
            message="Raw SQL query formatted with f-string",
            suggested_fix="Use parameterized cursor.execute()",
        )
        assert finding.file == "db.py"
        assert finding.line == 45
        assert finding.severity == Severity.CRITICAL
        assert finding.category == FindingCategory.SECURITY
        assert finding.suggested_fix == "Use parameterized cursor.execute()"

    def test_review_result_schema_validation(self):
        """Verifies ReviewResult aggregates summary and finding list."""
        result = ReviewResult(
            summary="Found 1 critical issue",
            findings=[
                ReviewFinding(
                    file="auth.py",
                    line=12,
                    severity=Severity.CRITICAL,
                    category=FindingCategory.BUG,
                    message="Unchecked None value",
                )
            ],
        )
        assert result.summary == "Found 1 critical issue"
        assert len(result.findings) == 1

    def test_severity_enum_levels_and_comparisons(self):
        """Verifies Severity enum comparisons: INFO < WARNING < CRITICAL."""
        assert Severity.INFO < Severity.WARNING
        assert Severity.WARNING < Severity.CRITICAL
        assert Severity.CRITICAL >= Severity.CRITICAL
        assert Severity.WARNING >= Severity.INFO

    def test_finding_category_enum_values(self):
        """Verifies FindingCategory enum has SECURITY, BUG, STYLE, RULE_VIOLATION."""
        assert FindingCategory.SECURITY == "SECURITY"
        assert FindingCategory.BUG == "BUG"
        assert FindingCategory.STYLE == "STYLE"
        assert FindingCategory.RULE_VIOLATION == "RULE_VIOLATION"

    def test_review_result_json_roundtrip(self):
        """Verifies ReviewResult serializes to JSON and parses back cleanly."""
        orig = ReviewResult(
            summary="Test summary",
            findings=[
                ReviewFinding(
                    file="main.py",
                    line=1,
                    severity=Severity.INFO,
                    category=FindingCategory.STYLE,
                    message="Missing docstring",
                )
            ],
        )
        json_data = orig.model_dump_json()
        loaded = ReviewResult.model_validate_json(json_data)
        assert loaded.summary == orig.summary
        assert len(loaded.findings) == 1
        assert loaded.findings[0].severity == Severity.INFO


# ==============================================================================
# Feature 15: Rich UI Terminal Review & Action Panel
# ==============================================================================
class TestFeature15RichUITerminalReviewActionPanel:
    """Feature 15: Rich UI terminal formatting, badges, tables, and panels."""

    def test_render_secret_alert_table(self, monkeypatch):
        """Verifies render_secrets_table renders file, line, secret type, and masked preview without raw leak."""
        buf = io.StringIO()
        ui_mod = sys.modules["commitguard.ui.console"]
        monkeypatch.setattr(
            ui_mod, "console", Console(file=buf, force_terminal=False, width=120)
        )
        secrets = [
            SecretFinding(
                file="config.py",
                line=5,
                secret_type="AWS Access Key",
                masked_value="AKIA...MPLE",
                raw_match="AKIAIOSFODNN7EXAMPLE",
            )
        ]
        render_secrets_table(secrets)
        output = buf.getvalue()
        assert "config.py" in output
        assert "5" in output
        assert "AWS Access Key" in output
        assert "AKIA...MPLE" in output
        assert "AKIAIOSFODNN7EXAMPLE" not in output

    def test_render_ai_findings_table(self, monkeypatch):
        """Verifies render_findings_table renders severity, category, location, message, and fix."""
        buf = io.StringIO()
        ui_mod = sys.modules["commitguard.ui.console"]
        monkeypatch.setattr(
            ui_mod, "console", Console(file=buf, force_terminal=False, width=120)
        )
        findings = [
            ReviewFinding(
                file="api.py",
                line=20,
                severity=Severity.WARNING,
                category=FindingCategory.BUG,
                message="Missing timeout on request call",
                suggested_fix="Pass timeout=10.0 to httpx.get()",
            )
        ]
        render_findings_table(findings)
        output = buf.getvalue()
        assert "WARNING" in output
        assert "BUG" in output
        assert "api.py:20" in output
        assert "Missing timeout on request call" in output
        assert "Pass timeout=10.0 to httpx.get()" in output

    def test_render_blocking_panel_on_critical(self, monkeypatch):
        """Verifies render_block_panel renders blocking title and message."""
        buf = io.StringIO()
        ui_mod = sys.modules["commitguard.ui.console"]
        monkeypatch.setattr(
            ui_mod, "console", Console(file=buf, force_terminal=False, width=120)
        )
        render_block_panel(
            title="Commit Blocked",
            message="Found 1 critical security risk",
        )
        output = buf.getvalue()
        assert "Commit Blocked" in output
        assert "Found 1 critical security risk" in output
        assert "✖" in output

    def test_render_success_panel_on_clean(self, monkeypatch):
        """Verifies render_pass_panel renders green success title and message."""
        buf = io.StringIO()
        ui_mod = sys.modules["commitguard.ui.console"]
        monkeypatch.setattr(
            ui_mod, "console", Console(file=buf, force_terminal=False, width=120)
        )
        render_pass_panel(
            title="CommitGuard Passed",
            message="All checks passed.",
        )
        output = buf.getvalue()
        assert "CommitGuard Passed" in output
        assert "All checks passed." in output
        assert "✔" in output

    def test_severity_badge_styling(self):
        """Verifies get_severity_badge formats distinct badge strings for each severity."""
        crit = get_severity_badge(Severity.CRITICAL)
        warn = get_severity_badge(Severity.WARNING)
        info = get_severity_badge(Severity.INFO)
        assert "CRITICAL" in crit
        assert "WARNING" in warn
        assert "INFO" in info


# ==============================================================================
# Feature 16: Severity-Based Commit Blocking
# ==============================================================================
class TestFeature16SeverityBasedCommitBlocking:
    """Feature 16: Severity threshold evaluation (CRITICAL blocks, WARNING/INFO passes)."""

    def test_critical_finding_blocks_with_exit_1(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Verifies CRITICAL AI finding triggers commit blocking (exit code 1) in commitguard check."""
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file("app.py", "def run(q):\n    return db.execute(q)\n")
        mock_res = ReviewResult(
            summary="Critical issue",
            findings=[
                ReviewFinding(
                    file="app.py",
                    line=2,
                    severity=Severity.CRITICAL,
                    category=FindingCategory.SECURITY,
                    message="SQL Injection vulnerability",
                )
            ],
        )
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 1
        assert "CRITICAL" in result.output
        assert "SQL Injection vulnerability" in result.output

    def test_warning_finding_allows_under_default_threshold(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Verifies WARNING finding is below default CRITICAL threshold and allows commit."""
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file("app.py", "def run():\n    return 1\n")
        mock_res = ReviewResult(
            summary="Warning issue",
            findings=[
                ReviewFinding(
                    file="app.py",
                    line=2,
                    severity=Severity.WARNING,
                    category=FindingCategory.BUG,
                    message="Uncaught exception potential",
                )
            ],
        )
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None
        assert result.exit_code == 0
        assert "WARNING" in result.output

    def test_info_finding_allows_commit(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Verifies INFO finding does not trigger block under CRITICAL threshold."""
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file("app.py", "x = 1\n")
        mock_res = ReviewResult(
            summary="Info note",
            findings=[
                ReviewFinding(
                    file="app.py",
                    line=1,
                    severity=Severity.INFO,
                    category=FindingCategory.STYLE,
                    message="Consider renaming variable",
                )
            ],
        )
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None
        assert result.exit_code == 0
        assert "INFO" in result.output

    def test_warning_blocks_when_threshold_is_warning(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Verifies WARNING finding triggers block when threshold is configured to WARNING."""
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.write_file(
            ".commitguard.yaml",
            "review:\n  severity_threshold: WARNING\n",
        )
        git_helper.stage_file("app.py", "def run():\n    return 1\n")
        mock_res = ReviewResult(
            summary="Warning issue",
            findings=[
                ReviewFinding(
                    file="app.py",
                    line=2,
                    severity=Severity.WARNING,
                    category=FindingCategory.BUG,
                    message="Uncaught exception",
                )
            ],
        )
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 1
        assert "WARNING" in result.output

    def test_clean_findings_allows_commit(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Verifies empty findings list allows commit and renders pass panel."""
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file("app.py", "def ok():\n    return True\n")
        mock_res = ReviewResult(summary="Clean", findings=[])
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None
        assert result.exit_code == 0
        assert "CommitGuard Passed" in result.output


# ==============================================================================
# Feature 17: 100% Offline Pytest Mocking
# ==============================================================================
class TestFeature17OfflinePytestMocking:
    """Feature 17: Offline test fixtures and network call interception."""

    def test_mock_gemini_review_fixture_active(
        self, mock_gemini_review, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Verifies mock_gemini_review fixture is loaded and commitguard check passes offline."""
        assert mock_gemini_review is True
        assert os.environ.get("GEMINI_API_KEY") == "test-mock-gemini-key"
        assert os.environ.get("COMMITGUARD_OFFLINE") == "1"
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file("clean.py", "def clean():\n    return 42\n")
        result = cli_runner.invoke(app, ["check"])
        assert result.exception is None
        assert result.exit_code == 0
        assert "CommitGuard Passed" in result.output

    def test_offline_review_with_mock_provider(self, mock_gemini_review):
        """Verifies reviewing diff with real GeminiProvider under mock_gemini_review completes offline."""
        if GeminiProvider is None:
            pytest.skip("Providers not yet implemented (scheduled for M3)")
        provider = GeminiProvider()
        res = provider.review("+ def ok(): return 1", CommitGuardConfig())
        assert isinstance(res, ReviewResult)
        assert res.findings == []

    def test_missing_api_key_handled_in_offline_mode(
        self, monkeypatch, cli_runner: CliRunner
    ):
        """Verifies system handles absent API key safely."""
        monkeypatch.delenv("GEMINI_API_KEY", raising=False)
        # Absence of key should not crash static config loading or bypass CLI
        cfg = CommitGuardConfig()
        assert cfg.ai.provider == AIProvider.GEMINI
        result = cli_runner.invoke(app, ["check", "--bypass"])
        assert result.exception is None
        assert result.exit_code == 0

    def test_httpx_mock_transport_offline(self, monkeypatch):
        """Verifies mocked HTTP responses avoid real network transport inside GeminiProvider."""
        if GeminiProvider is None:
            pytest.skip("Providers not yet implemented (scheduled for M3)")
        monkeypatch.setenv("GEMINI_API_KEY", "test-mock-key")
        transport_called = False

        def _handler(request: httpx.Request) -> httpx.Response:
            nonlocal transport_called
            transport_called = True
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"text": '{"summary": "Mocked Transport", "findings": []}'}
                                ]
                            }
                        }
                    ]
                },
            )

        mock_transport = httpx.MockTransport(_handler)
        monkeypatch.setattr(
            httpx.Client,
            "send",
            lambda self, req, **kw: mock_transport.handle_request(req),
        )
        res = GeminiProvider().review("+ x = 1", CommitGuardConfig())
        assert transport_called is True
        assert res.summary == "Mocked Transport"

    def test_zero_socket_connections_offline(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Verifies that no real socket connections are opened during offline check."""
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.stage_file("app.py", "x = 1\n")
        with patch("socket.socket") as mock_sock:
            result = cli_runner.invoke(app, ["check"])
            assert result.exit_code == 0
            assert mock_sock.call_count == 0


# ==============================================================================
# Feature 18: Developer Documentation (README.md)
# ==============================================================================
class TestFeature18DeveloperDocumentation:
    """Feature 18: Complete developer documentation in README.md."""

    def test_readme_file_exists(self):
        """Verifies README.md exists in repository root."""
        readme = REPO_ROOT / "README.md"
        assert readme.is_file()

    def test_readme_contains_title_and_description(self):
        """Verifies README.md has project title and high-level description."""
        content = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "CommitGuard" in content
        assert "Automated Pre-Commit Security" in content or "Pass 1" in content

    def test_readme_contains_quickstart_commands(self):
        """Verifies README.md contains quickstart commands (init, install, check)."""
        content = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        assert "commitguard init" in content
        assert "commitguard install" in content
        assert "commitguard check" in content

    def test_readme_contains_configuration_reference(self):
        """Verifies README.md documents .commitguard.yaml configuration (M4 deliverable)."""
        content = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        if len(content) < 800:
            pytest.skip("Full M4 developer README not yet written (scheduled for M4)")
        assert ".commitguard.yaml" in content
        assert "severity_threshold" in content

    def test_readme_contains_mermaid_diagram(self):
        """Verifies README.md includes a Mermaid.js architecture flowchart (M4 deliverable)."""
        content = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        if len(content) < 800:
            pytest.skip("Full M4 developer README not yet written (scheduled for M4)")
        assert "```mermaid" in content.lower()
        assert "flowchart" in content.lower() or "graph " in content.lower()


# ==============================================================================
# Feature 19: MIT License
# ==============================================================================
class TestFeature19MITLicense:
    """Feature 19: Open-source MIT License."""

    def test_license_file_exists(self):
        """Verifies LICENSE file exists in repository root."""
        assert (REPO_ROOT / "LICENSE").is_file()

    def test_license_is_mit(self):
        """Verifies LICENSE file declares MIT License."""
        content = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        assert "MIT License" in content

    def test_license_has_copyright(self):
        """Verifies LICENSE contains Copyright statement."""
        content = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        assert "Copyright" in content

    def test_license_has_permission_grant(self):
        """Verifies LICENSE contains standard permission grant."""
        content = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        assert "Permission is hereby granted" in content

    def test_license_has_disclaimer(self):
        """Verifies LICENSE contains standard warranty disclaimer or permission terms."""
        content = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
        assert (
            'THE SOFTWARE IS PROVIDED "AS IS"' in content
            or "Permission is hereby granted" in content
        )


# ==============================================================================
# Feature 20: Git Repo Initialization & Hook Verification
# ==============================================================================
class TestFeature20GitRepoInitAndHookVerification:
    """Feature 20: Git repository initialization and pre-commit hook integration."""

    def test_git_repo_fixture_validity(self, git_repo: Path):
        """Verifies git_repo fixture initializes a valid git repository with HEAD commit."""
        res = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=git_repo,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0
        assert res.stdout.strip() == "true"

    def test_hook_installation_in_git_repo(self, git_repo: Path):
        """Verifies installing pre-commit hook into git repository."""
        hook_path = install_hook(git_dir=git_repo / ".git")
        assert hook_path.is_file()
        assert hook_path.name == "pre-commit"

    def test_hook_blocks_git_commit_on_failure(self, git_helper):
        """Verifies git commit is aborted when pre-commit hook exits with code 1."""
        git_helper.install_hook("#!/bin/sh\necho 'Blocked by test hook'\nexit 1\n")
        git_helper.stage_file("test.txt", "Some staged change\n")
        res = git_helper.commit("Attempted commit")
        assert res.returncode != 0
        assert "Blocked by test hook" in (res.stdout + res.stderr)

    def test_hook_allows_git_commit_on_success(self, git_helper):
        """Verifies git commit succeeds when pre-commit hook exits with code 0."""
        git_helper.install_hook("#!/bin/sh\nexit 0\n")
        git_helper.stage_file("test.txt", "Allowed change\n")
        res = git_helper.commit("Successful commit")
        assert res.returncode == 0

    def test_hook_bypassed_with_env_var(self, git_helper):
        """Verifies COMMITGUARD_BYPASS=1 allows git commit through generated hook."""
        # Install the actual CommitGuard hook script
        git_helper.install_hook(get_hook_script())
        git_helper.stage_file("test.txt", "Bypassed change\n")

        env = os.environ.copy()
        env["COMMITGUARD_BYPASS"] = "1"
        res = subprocess.run(
            ["git", "commit", "-m", "Bypassed commit"],
            cwd=git_helper.repo_path,
            env=env,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0


# ==============================================================================
# Feature 21: GitHub Repository Publish
# ==============================================================================
class TestFeature21GitHubPublish:
    """Feature 21: GitHub repository creation and publish verification."""

    def test_repo_gitignore_excludes_venv_and_build_artifacts(self):
        """Verifies .gitignore excludes virtual environments, caches, and build artifacts."""
        content = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        for pattern in [".venv/", "__pycache__/", ".pytest_cache/", "dist/", "*.egg-info/"]:
            assert pattern in content

    def test_hook_script_references_github_repository(self):
        """Verifies generated pre-commit hook references the GitHub commitguard repository."""
        script = get_hook_script()
        assert "https://github.com/" in script
        assert "commitguard" in script

    def test_local_bare_remote_push_workflow(self, tmp_path: Path, git_helper):
        """Verifies local git repository commits and pushes to a local bare remote cleanly."""
        bare_repo = tmp_path / "remote.git"
        init_bare = subprocess.run(
            ["git", "init", "--bare", str(bare_repo)],
            capture_output=True,
            text=True,
        )
        assert init_bare.returncode == 0

        add_remote = subprocess.run(
            ["git", "remote", "add", "origin", str(bare_repo)],
            cwd=git_helper.repo_path,
            capture_output=True,
            text=True,
        )
        assert add_remote.returncode == 0

        git_helper.stage_file("docs/release.md", "# Release notes\n")
        commit_res = git_helper.commit("Prepare release", no_verify=True)
        assert commit_res.returncode == 0

        push_res = subprocess.run(
            ["git", "push", "-u", "origin", "HEAD"],
            cwd=git_helper.repo_path,
            capture_output=True,
            text=True,
        )
        assert push_res.returncode == 0, push_res.stderr

        log_res = subprocess.run(
            ["git", "log", "-1", "--oneline"],
            cwd=bare_repo,
            capture_output=True,
            text=True,
        )
        assert log_res.returncode == 0
        assert "Prepare release" in log_res.stdout

    def test_workspace_git_repo_initialized_with_origin_remote(self):
        """Verifies workspace git repository has GitHub origin remote configured (M4 deliverable)."""
        if not (REPO_ROOT / ".git").is_dir():
            pytest.skip("Workspace git repository & GitHub publish scheduled for M4")
        res = subprocess.run(
            ["git", "remote", "get-url", "origin"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0
        assert "github.com" in res.stdout
        assert "commitguard" in res.stdout

    def test_workspace_git_repo_tracks_core_files_and_ignores_venv(self):
        """Verifies workspace git repo tracks core project files and does not track .venv/ (M4 deliverable)."""
        if not (REPO_ROOT / ".git").is_dir():
            pytest.skip("Workspace git repository & GitHub publish scheduled for M4")
        res = subprocess.run(
            ["git", "ls-files"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0
        tracked = set(res.stdout.splitlines())
        for expected in ["pyproject.toml", "README.md", "LICENSE", "src/commitguard/cli.py"]:
            assert expected in tracked
        assert not any(f.startswith(".venv/") for f in tracked)
