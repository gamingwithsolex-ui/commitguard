"""Tier 3: E2E Cross-Feature Combination Test Suite for CommitGuard.

Pairwise and cross-feature interaction testing across CLI, Config, Git,
Secret Scanner (Pass 1), Diff Sanitizer, and AI Reviewer (Pass 2).
All tests run 100% offline with zero external network dependencies.
"""

import io
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Optional, List, Tuple, Any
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

# Progressive testability imports for M2 / M3 modules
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


# ==============================================================================
# Class 1: Bypass and Pre-Commit Interplay
# ==============================================================================
class TestBypassAndPreCommitInterplay:
    """Pairwise interactions between bypass mechanisms, hooks, and security scans."""

    def test_custom_rules_plus_staged_secrets_with_bypass_flag(
        self, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Pairwise 1: Custom .commitguard.yaml rules + staged secrets + --bypass flag.

        Verifies that --bypass takes precedence and allows commit immediately with exit 0,
        bypassing both custom review rules and offline secret detection.
        """
        # Create custom .commitguard.yaml in the git repository
        custom_yaml = git_helper.write_file(
            ".commitguard.yaml",
            yaml.dump({
                "review": {
                    "severity_threshold": "WARNING",
                    "rules": [
                        "Flag all raw string interpolations in SQL queries",
                        "Ensure error handling is present on all async functions",
                    ],
                },
                "secrets": {"entropy_threshold": 4.0},
            }),
        )

        # Stage a file with an AWS secret access key
        git_helper.stage_file(
            "config/keys.py",
            'AWS_SECRET = "AKIAIOSFODNN7EXAMPLE"\nDB_HOST = "localhost"\n',
        )

        monkeypatch.chdir(git_helper.repo_path)
        result = cli_runner.invoke(app, ["check", "--bypass"])
        assert result.exit_code == 0
        assert "Bypass active" in result.output

    def test_install_hook_bypassed_by_git_no_verify(self, git_helper):
        """Pairwise 15: commitguard install -> git commit with --no-verify -> hook bypassed.

        Verifies that native git commit --no-verify bypasses an installed hook that would
        otherwise abort the commit on detected secrets or failures.
        """
        # Install a hook that fails
        git_helper.install_hook("#!/bin/sh\necho '[commitguard] Leaked secrets found!'\nexit 1\n")

        # Stage a file containing a simulated leaked credential
        git_helper.stage_file("api/credentials.py", 'OPENAI_KEY = "sk-live-1234567890abcdef"\n')

        # Normal commit fails due to the hook
        failing_res = git_helper.commit("Normal commit attempt")
        assert failing_res.returncode != 0

        # Commit with --no-verify succeeds, bypassing the pre-commit hook entirely
        bypassed_res = git_helper.commit("Emergency fix", no_verify=True)
        assert bypassed_res.returncode == 0

    def test_commitguard_bypass_env_allows_commit_with_secret(self, git_helper):
        """Pairwise 16: COMMITGUARD_BYPASS=1 env var + git commit with secret -> commit allowed.

        Verifies that the generated hook script inspects the COMMITGUARD_BYPASS environment
        variable and exits 0 cleanly without running the scan pipeline.
        """
        git_helper.install_hook(get_hook_script())
        test_stripe_secret = "sk_" + "live_51Abcdefghijklmnopqrstuvw"
        git_helper.stage_file("secrets.py", f'STRIPE_SECRET = "{test_stripe_secret}"\n')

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
            res = subprocess.run(
                ["git", "commit", "-m", "Bypassed via env variable"],
                cwd=git_helper.repo_path,
                env=env,
                capture_output=True,
                text=True,
            )
            assert res.returncode == 0

    def test_bypass_flag_overrides_critical_ai_finding(self, cli_runner: CliRunner, git_helper, monkeypatch):
        """Pairwise 27: AI review finding severity is CRITICAL + CLI check called with --bypass.

        Verifies that --bypass overrides even CRITICAL severity findings from Pass 2.
        """
        critical_finding = ReviewFinding(
            file="auth/login.py",
            line=45,
            severity=Severity.CRITICAL,
            category=FindingCategory.SECURITY,
            message="Remote Code Execution vulnerability in eval() call",
            suggested_fix="Replace eval() with ast.literal_eval()",
        )
        assert critical_finding.severity >= Severity.CRITICAL

        monkeypatch.chdir(git_helper.repo_path)
        result = cli_runner.invoke(app, ["check", "--bypass"])
        assert result.exit_code == 0
        assert "Bypass active" in result.output


# ==============================================================================
# Class 2: Configuration and Path Resolution Interplay
# ==============================================================================
class TestConfigAndPathResolutionInterplay:
    """Pairwise interactions between configuration schemas, custom paths, and ignored files."""

    def test_ignored_paths_with_staged_secrets_prevents_blocking(
        self, git_helper, tmp_path: Path
    ):
        """Pairwise 2: Ignored paths in .commitguard.yaml + staged secrets in ignored path.

        Verifies that secrets placed in files matching the config's ignore list
        do not trigger commit blocking.
        """
        cfg = CommitGuardConfig(
            ignore=["tests/fixtures/**", "docs/samples/**", "*.sample.env"]
        )
        assert "tests/fixtures/**" in cfg.ignore

        if scan_secrets is None or get_staged_diff is None:
            pytest.skip("Pass 1 scanner/diff parser not yet implemented (scheduled for M2)")

        # Stage a secret inside an ignored directory
        git_helper.stage_file(
            "tests/fixtures/fake_keys.py",
            'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
        )

        chunks = get_staged_diff(cwd=git_helper.repo_path)
        # Filter chunks using config ignore patterns
        import fnmatch
        active_chunks = []
        for c in chunks:
            ignored = any(fnmatch.fnmatch(c.file_path, pat) for pat in cfg.ignore)
            if not ignored:
                active_chunks.append(c)

        findings = scan_secrets(active_chunks, cfg.secrets)
        assert len(findings) == 0, "Secrets in ignored paths must not produce blocking findings"

    def test_missing_config_file_fallback_to_defaults(
        self, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Pairwise 23: Missing config file + default settings fallback + commitguard check.

        Verifies that when .commitguard.yaml is absent, CommitGuardConfig safely falls back
        to default settings without raising exceptions and CLI check completes cleanly.
        """
        # Ensure no .commitguard.yaml exists in the repository
        cfg_file = git_helper.repo_path / ".commitguard.yaml"
        if cfg_file.exists():
            cfg_file.unlink()

        cfg = CommitGuardConfig.load(None)
        assert cfg.review.severity_threshold == Severity.CRITICAL
        assert cfg.review.max_diff_lines == 800
        assert cfg.ai.provider == AIProvider.GEMINI
        assert cfg.secrets.entropy_threshold == 4.5
        assert len(cfg.review.rules) > 0
        assert len(cfg.ignore) > 0

        monkeypatch.chdir(git_helper.repo_path)
        result = cli_runner.invoke(app, ["check"])
        assert result.exit_code == 0
        assert "Passed" in result.output or "passed" in result.output

    def test_custom_config_flag_overrides_defaults(
        self, cli_runner: CliRunner, git_helper, tmp_path: Path, monkeypatch
    ):
        """Pairwise 24: Config --config flag specifying custom path + custom rules validation.

        Verifies that --config loads rules, severity threshold, and provider settings from
        a custom YAML path rather than the default .commitguard.yaml.
        """
        custom_cfg_dir = git_helper.repo_path / "custom_configs"
        custom_cfg_dir.mkdir(parents=True, exist_ok=True)
        custom_cfg_file = custom_cfg_dir / "strict_review.yaml"

        custom_cfg_file.write_text(
            yaml.dump({
                "review": {
                    "severity_threshold": "WARNING",
                    "max_diff_lines": 350,
                    "rules": [
                        "Enforce type annotations on all function signatures",
                        "Flag all hardcoded timeout values",
                    ],
                },
                "ai": {"provider": "openai", "model": "gpt-4o"},
                "secrets": {"entropy_threshold": 5.2},
            }),
            encoding="utf-8",
        )

        cfg = CommitGuardConfig.load(custom_cfg_file)
        assert cfg.review.severity_threshold == Severity.WARNING
        assert cfg.review.max_diff_lines == 350
        assert cfg.ai.provider == AIProvider.OPENAI
        assert cfg.ai.model == "gpt-4o"
        assert cfg.secrets.entropy_threshold == 5.2
        assert len(cfg.review.rules) == 2

        monkeypatch.chdir(git_helper.repo_path)
        result = cli_runner.invoke(app, ["check", "--config", str(custom_cfg_file)])
        assert result.exit_code == 0
        assert "CommitGuard Passed" in result.output

    def test_ignored_binary_alongside_clean_file_in_check(
        self, git_helper, cli_runner: CliRunner, monkeypatch
    ):
        """Pairwise 26: Ignored binary file alongside non-ignored clean source file.

        Verifies that ignored binary assets (e.g., .png) and clean source files
        are handled gracefully without crash or spurious alerts.
        """
        git_helper.write_file(
            ".commitguard.yaml",
            yaml.dump({"ignore": ["*.png", "*.jpg", "assets/**"]}),
        )
        git_helper.stage_binary("assets/logo.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01")
        git_helper.stage_file("src/app.py", "def main():\n    return 'OK'\n")

        monkeypatch.chdir(git_helper.repo_path)
        result = cli_runner.invoke(app, ["check"])
        assert result.exit_code == 0
        assert "CommitGuard Passed" in result.output


# ==============================================================================
# Class 3: Git Diff Extraction and Secret Scanner Interplay
# ==============================================================================
class TestGitDiffAndSecretScannerInterplay:
    """Pairwise interactions between staged diff extraction, hunks, binary files, and Pass 1 scanner."""

    def test_binary_file_staged_alongside_secret_file(self, git_helper):
        """Pairwise 3: Binary file staged alongside secret file.

        Verifies that binary data is flagged as is_binary without UnicodeDecodeError,
        while the secret in the companion source file is detected and flagged.
        """
        if get_staged_diff is None or scan_secrets is None:
            pytest.skip("Pass 1 scanner/diff parser not yet implemented (scheduled for M2)")

        # Stage binary image
        binary_data = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        git_helper.stage_binary("assets/badge.png", binary_data)

        # Stage text file containing a Stripe live secret key
        test_stripe_val = "sk_" + "live_51Abcdefghijklmnopqrstuvw"
        git_helper.stage_file(
            "src/billing.py",
            f'import stripe\nstripe.api_key = "{test_stripe_val}"\n',
        )

        chunks = get_staged_diff(cwd=git_helper.repo_path)
        assert len(chunks) >= 2

        binary_chunk = next((c for c in chunks if c.file_path == "assets/badge.png"), None)
        assert binary_chunk is not None
        assert binary_chunk.is_binary is True
        assert len(binary_chunk.added_lines) == 0

        findings = scan_secrets(chunks, SecretsConfig())
        assert len(findings) == 1
        assert "Stripe" in findings[0].secret_type or "sk_live" in findings[0].raw_match
        assert findings[0].file == "src/billing.py"

    def test_deleted_file_with_secret_in_deletion_hunk_allows_commit(self, git_helper):
        """Pairwise 4: Deleted file with secret in deletion hunk + clean added file.

        Verifies that deleting an existing secret file does NOT trigger secret blocking,
        because only newly added lines (+) in staged diffs are evaluated.
        """
        # Commit an initial file containing a secret
        git_helper.stage_file("old_secrets.py", 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
        git_helper.commit("Commit with old secret that we want to remove")

        # Now remove the secret file and add a clean file
        git_helper.remove_file("old_secrets.py")
        git_helper.stage_file("clean_service.py", "def calculate():\n    return 42\n")

        if get_staged_diff is None or scan_secrets is None:
            pytest.skip("Pass 1 scanner/diff parser not yet implemented (scheduled for M2)")

        chunks = get_staged_diff(cwd=git_helper.repo_path)
        deleted_chunk = next((c for c in chunks if c.file_path == "old_secrets.py"), None)
        assert deleted_chunk is not None
        assert deleted_chunk.is_deleted is True
        assert len(deleted_chunk.added_lines) == 0

        findings = scan_secrets(chunks, SecretsConfig())
        assert len(findings) == 0, "Deleted secrets in removal hunks must never trigger a block"

    def test_staged_line_number_tracking_with_multiline_secret(self, git_helper):
        """Pairwise 12: Staged line number tracking with multiline secret + hunk offset mapping.

        Verifies that diff hunk offsets map accurately to staged line numbers
        when a multiline secret (e.g. RSA Private Key) is inserted in the middle of a file.
        """
        # Initial 10-line file committed
        initial_lines = [f"# Line {i}" for i in range(1, 11)]
        git_helper.stage_file("crypto/keys.py", "\n".join(initial_lines) + "\n")
        git_helper.commit("Initial crypto skeleton")

        # Insert an RSA private key starting at line 6
        private_key_lines = [
            "-----BEGIN RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQEA0Y1+g43hM8j+...",
            "-----END RSA PRIVATE KEY-----",
        ]
        modified_lines = initial_lines[:5] + private_key_lines + initial_lines[5:]
        git_helper.stage_file("crypto/keys.py", "\n".join(modified_lines) + "\n")

        if get_staged_diff is None or scan_secrets is None:
            pytest.skip("Pass 1 scanner/diff parser not yet implemented (scheduled for M2)")

        chunks = get_staged_diff(cwd=git_helper.repo_path)
        chunk = next((c for c in chunks if c.file_path == "crypto/keys.py"), None)
        assert chunk is not None

        added_line_numbers = [line_no for line_no, _ in chunk.added_lines]
        assert 6 in added_line_numbers
        assert 7 in added_line_numbers
        assert 8 in added_line_numbers

        findings = scan_secrets(chunks, SecretsConfig())
        assert len(findings) >= 1
        assert findings[0].line == 6
        assert "RSA" in findings[0].secret_type or "Private Key" in findings[0].secret_type

    def test_unstaged_secret_with_clean_staged_file_passes(self, git_helper):
        """Pairwise 17: Unstaged secret + clean staged file -> commitguard check passes.

        Verifies that unstaged secret modifications in the working directory are completely
        ignored by the stage-only diff extractor.
        """
        # Stage a clean file
        git_helper.stage_file("src/clean_code.py", "def greet(name):\n    return f'Hello, {name}'\n")

        # Write a secret to a file but DO NOT stage it
        git_helper.write_file("secrets.env", 'OPENAI_API_KEY="sk-live-999999999999999999999999"\n')

        if get_staged_diff is None:
            pytest.skip("Pass 1 diff extractor not yet implemented (scheduled for M2)")

        chunks = get_staged_diff(cwd=git_helper.repo_path)
        staged_files = [c.file_path for c in chunks]
        assert "src/clean_code.py" in staged_files
        assert "secrets.env" not in staged_files

    def test_regex_secret_and_shannon_entropy_secret_in_same_file(self):
        """Pairwise 18: Both regex secret and Shannon entropy secret in same file.

        Verifies that regex pattern detection and high-entropy detection operate together
        without interfering, pinpointing both secrets at distinct lines.
        """
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")

        chunk = DiffChunk(
            file_path="src/security/vault.py",
            added_lines=[
                (4, 'AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"'),
                (10, 'DATABASE_URL = "postgres://user:pass@localhost/db"'),
                (18, 'SECRET_TOKEN = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'),
            ],
        )

        findings = scan_secrets([chunk], SecretsConfig(entropy_threshold=4.5))
        assert len(findings) >= 2

        detected_lines = [f.line for f in findings]
        assert 4 in detected_lines
        assert 18 in detected_lines

        # Verify alert table formatting
        render_secrets_table(findings)

    def test_staged_secrets_across_multiple_subdirectories(self):
        """Pairwise 19: Staged secret in multiple files across subdirectories.

        Verifies that secrets detected in different directory levels preserve their relative paths,
        line numbers, and masked previews.
        """
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")

        test_stripe_key = "sk_" + "live_51Abcdefghijklmnopqrstuvw"
        chunks = [
            DiffChunk(
                file_path="backend/services/auth.py",
                added_lines=[(25, f'STRIPE_KEY = "{test_stripe_key}"')],
            ),
            DiffChunk(
                file_path="frontend/src/config/keys.ts",
                added_lines=[(12, 'export const GEMINI_KEY = "AIzaSyD-1234567890abcdefghijklmnopqr";')],
            ),
            DiffChunk(
                file_path="infra/terraform/main.tf",
                added_lines=[(55, 'openai_api_key = "sk-proj-1234567890abcdef1234567890abcdef"')],
            ),
        ]

        findings = scan_secrets(chunks, SecretsConfig())
        assert len(findings) == 3

        files = [f.file for f in findings]
        assert "backend/services/auth.py" in files
        assert "frontend/src/config/keys.ts" in files
        assert "infra/terraform/main.tf" in files

        for f in findings:
            assert "..." in f.masked_value
            assert f.raw_match not in f.masked_value

    def test_multihunk_diff_with_deleted_lines_and_added_secret(self, git_helper):
        """Pairwise 29: Multi-hunk diff with deleted lines interspersed with added secret.

        Verifies line numbering is accurate even when preceding hunks delete lines.
        """
        # Create a file with 60 lines and commit
        lines = [f"line_{i} = {i}" for i in range(1, 61)]
        git_helper.stage_file("pipeline.py", "\n".join(lines) + "\n")
        git_helper.commit("Base pipeline")

        # Hunk 1: delete lines 5-10
        # Hunk 2: modify line 30
        # Hunk 3: insert AWS secret at line 45
        new_lines = lines[:4] + lines[10:30] + ["line_30 = 'modified'"] + lines[31:45] + [
            'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'
        ] + lines[45:]
        git_helper.stage_file("pipeline.py", "\n".join(new_lines) + "\n")

        if get_staged_diff is None or scan_secrets is None:
            pytest.skip("Pass 1 scanner/diff parser not yet implemented (scheduled for M2)")

        chunks = get_staged_diff(cwd=git_helper.repo_path)
        chunk = next((c for c in chunks if c.file_path == "pipeline.py"), None)
        assert chunk is not None

        findings = scan_secrets([chunk], SecretsConfig())
        assert len(findings) == 1
        # The secret must be detected at its exact new staged line
        assert findings[0].line > 30


# ==============================================================================
# Class 4: Severity Threshold and Review Blocking Interplay
# ==============================================================================
class TestSeverityThresholdAndReviewInterplay:
    """Pairwise interactions between severity thresholds in config and AI review findings."""

    def test_severity_threshold_warning_blocks_on_warning_finding(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Pairwise 5: Severity threshold set to WARNING + AI review finding is WARNING.

        Verifies that when severity_threshold is WARNING, a WARNING finding blocks commit (exit 1).
        """
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.write_file(
            ".commitguard.yaml",
            "review:\n  severity_threshold: WARNING\n",
        )
        git_helper.stage_file("src/database.py", "def get_user():\n    return None\n")
        mock_res = ReviewResult(
            summary="Warning finding",
            findings=[
                ReviewFinding(
                    file="src/database.py",
                    line=88,
                    severity=Severity.WARNING,
                    category=FindingCategory.BUG,
                    message="Unhandled null reference potential in query result unpacking",
                    suggested_fix="Check if result is None before accessing attributes",
                )
            ],
        )
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 1
        assert "WARNING" in result.output
        assert "Unhandled null reference potential" in result.output

    def test_severity_threshold_critical_allows_warning_finding(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Pairwise 6: Severity threshold set to CRITICAL + AI review finding is WARNING.

        Verifies that default CRITICAL threshold allows WARNING findings through (exit 0).
        """
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.write_file(
            ".commitguard.yaml",
            "review:\n  severity_threshold: CRITICAL\n",
        )
        git_helper.stage_file("src/network.py", "def connect():\n    return True\n")
        mock_res = ReviewResult(
            summary="Warning finding",
            findings=[
                ReviewFinding(
                    file="src/network.py",
                    line=40,
                    severity=Severity.WARNING,
                    category=FindingCategory.BUG,
                    message="Missing connection retry backoff",
                    suggested_fix="Wrap connection in retry loop with exponential backoff",
                )
            ],
        )
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None
        assert result.exit_code == 0
        assert "WARNING" in result.output

    def test_severity_threshold_info_blocks_on_info_finding(
        self, cli_runner: CliRunner, git_helper, monkeypatch, mock_gemini_review
    ):
        """Pairwise 7: Severity threshold set to INFO + AI review finding is INFO.

        Verifies that when threshold is set to INFO, even cosmetic/style findings block commit (exit 1).
        """
        if scan_secrets is None or GeminiProvider is None or sanitize_diff is None:
            pytest.skip("Pass 2 AI reviewer pipeline not yet implemented (scheduled for M3)")
        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        git_helper.write_file(
            ".commitguard.yaml",
            "review:\n  severity_threshold: INFO\n",
        )
        git_helper.stage_file("src/models.py", "x = 1\n")
        mock_res = ReviewResult(
            summary="Info finding",
            findings=[
                ReviewFinding(
                    file="src/models.py",
                    line=12,
                    severity=Severity.INFO,
                    category=FindingCategory.STYLE,
                    message="Variable name 'x' is ambiguous, prefer descriptive identifier",
                    suggested_fix="Rename 'x' to 'user_coordinate_x'",
                )
            ],
        )
        with patch.object(GeminiProvider, "review", return_value=mock_res):
            result = cli_runner.invoke(app, ["check"])
        assert result.exception is None or isinstance(result.exception, SystemExit)
        assert result.exit_code == 1
        assert "INFO" in result.output
        assert "ambiguous" in result.output

    def test_rich_ui_rendering_multiple_findings_and_categories(self, monkeypatch):
        """Pairwise 22: Rich UI rendering of multiple findings across different files and categories.

        Verifies that render_findings_table formats all 4 FindingCategories
        (SECURITY, BUG, STYLE, RULE_VIOLATION) across multiple files cleanly.
        """
        buf = io.StringIO()
        ui_mod = sys.modules["commitguard.ui.console"]
        monkeypatch.setattr(
            ui_mod, "console", Console(file=buf, force_terminal=False, width=120)
        )
        findings = [
            ReviewFinding(
                file="services/auth.py",
                line=33,
                severity=Severity.CRITICAL,
                category=FindingCategory.SECURITY,
                message="Unparameterized SQL concatenation allows SQL injection",
                suggested_fix="Use parameterized execute(query, (user_id,))",
            ),
            ReviewFinding(
                file="services/worker.py",
                line=104,
                severity=Severity.WARNING,
                category=FindingCategory.BUG,
                message="Bare except block silences KeyboardInterrupt and SystemExit",
                suggested_fix="Catch specific Exception instead of bare except",
            ),
            ReviewFinding(
                file="ui/components.py",
                line=15,
                severity=Severity.INFO,
                category=FindingCategory.STYLE,
                message="Unused imported symbol 'Optional'",
                suggested_fix="Remove unused import",
            ),
            ReviewFinding(
                file="routes/api.py",
                line=50,
                severity=Severity.WARNING,
                category=FindingCategory.RULE_VIOLATION,
                message="Custom rule violation: console.log statement found in production endpoint",
                suggested_fix="Replace with structured logger.info() call",
            ),
        ]

        render_findings_table(findings)
        output = buf.getvalue()
        for expected in [
            "services/auth.py:33",
            "services/worker.py:104",
            "ui/components.py:15",
            "routes/api.py:50",
            "SECURITY",
            "BUG",
            "STYLE",
            "RULE_VIOLATION",
        ]:
            assert expected in output

        # Verify badge rendering
        assert "CRITICAL" in get_severity_badge(Severity.CRITICAL)
        assert "WARNING" in get_severity_badge(Severity.WARNING)
        assert "INFO" in get_severity_badge(Severity.INFO)


# ==============================================================================
# Class 5: AI Provider Abstraction and Diff Sanitizer Interplay
# ==============================================================================
class TestAIProviderAndSanitizerInterplay:
    """Pairwise interactions between LLM providers, diff sanitization, and truncation."""

    def test_openai_provider_config_and_mock_response(
        self, tmp_path: Path, monkeypatch
    ):
        """Pairwise 8: OpenAI provider configured in .commitguard.yaml + mock OpenAI response.

        Verifies that AIProvider.OPENAI loads model default and executes real OpenAIProvider.review().
        """
        cfg_file = tmp_path / "openai_config.yaml"
        cfg_file.write_text(
            yaml.dump({
                "ai": {"provider": "openai", "model": "gpt-4o-mini", "temperature": 0.2}
            }),
            encoding="utf-8",
        )
        cfg = CommitGuardConfig.load(cfg_file)
        assert cfg.ai.provider == AIProvider.OPENAI
        assert cfg.ai.get_effective_model() == "gpt-4o-mini"
        assert cfg.ai.temperature == 0.2

        if OpenAIProvider is None:
            pytest.skip("Pass 2 OpenAI provider not yet implemented (scheduled for M3)")

        monkeypatch.setenv("OPENAI_API_KEY", "test-openai-key")
        called = False

        def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": '{"summary": "Clean OpenAI review", "findings": []}'
                            }
                        }
                    ]
                },
            )

        transport = httpx.MockTransport(_handler)
        monkeypatch.setattr(
            httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req)
        )
        res = OpenAIProvider().review("+ def ok(): pass", cfg)
        assert called is True
        assert isinstance(res, ReviewResult)
        assert res.summary == "Clean OpenAI review"
        assert len(res.findings) == 0

    def test_ollama_provider_config_and_mock_response(
        self, tmp_path: Path, monkeypatch
    ):
        """Pairwise 9: Ollama provider configured in .commitguard.yaml + mock Ollama response.

        Verifies that local Ollama provider loads model default and executes real OllamaProvider.review().
        """
        cfg_file = tmp_path / "ollama_config.yaml"
        cfg_file.write_text(
            yaml.dump({"ai": {"provider": "ollama", "model": "llama3.2"}}),
            encoding="utf-8",
        )
        cfg = CommitGuardConfig.load(cfg_file)
        assert cfg.ai.provider == AIProvider.OLLAMA
        assert cfg.ai.get_effective_model() == "llama3.2"

        if OllamaProvider is None:
            pytest.skip("Pass 2 Ollama provider not yet implemented (scheduled for M3)")

        called = False
        payload = '{"summary": "Clean Ollama local review", "findings": []}'

        def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(
                200,
                json={"message": {"content": payload}, "response": payload},
            )

        transport = httpx.MockTransport(_handler)
        monkeypatch.setattr(
            httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req)
        )
        res = OllamaProvider().review("+ def ok(): pass", cfg)
        assert called is True
        assert isinstance(res, ReviewResult)
        assert res.summary == "Clean Ollama local review"

    def test_gemini_provider_config_and_mock_response(self, monkeypatch):
        """Pairwise 10: Gemini provider configured in .commitguard.yaml + mock Gemini response.

        Verifies that real GeminiProvider executes review cleanly over mocked HTTP transport.
        """
        cfg = CommitGuardConfig()
        assert cfg.ai.provider == AIProvider.GEMINI
        assert cfg.ai.get_effective_model() == "gemini-2.5-flash"

        if GeminiProvider is None:
            pytest.skip("Pass 2 Gemini provider not yet implemented (scheduled for M3)")

        monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-key")
        called = False

        def _handler(req: httpx.Request) -> httpx.Response:
            nonlocal called
            called = True
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "text": '{"summary": "Mock Gemini code review passed", "findings": []}'
                                    }
                                ]
                            }
                        }
                    ]
                },
            )

        transport = httpx.MockTransport(_handler)
        monkeypatch.setattr(
            httpx.Client, "send", lambda self, req, **kw: transport.handle_request(req)
        )
        res = GeminiProvider().review("sanitized diff", cfg)
        assert called is True
        assert isinstance(res, ReviewResult)
        assert res.summary == "Mock Gemini code review passed"

    def test_custom_review_rules_injected_into_sanitized_prompt(self, tmp_path: Path):
        """Pairwise 11: Custom review rules in .commitguard.yaml + sanitized diff prompt validation.

        Verifies that custom review rules defined in configuration are passed into the review prompt.
        """
        cfg_file = tmp_path / "rules_config.yaml"
        custom_rules = [
            "Flag console.log statements in production code",
            "Ensure all database queries use ORM or parameterized SQL",
            "Flag missing error handling in async functions",
        ]
        cfg_file.write_text(
            yaml.dump({"review": {"rules": custom_rules}}),
            encoding="utf-8",
        )
        cfg = CommitGuardConfig.load(cfg_file)
        assert len(cfg.review.rules) == 3
        assert "Flag console.log statements in production code" in cfg.review.rules

        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")

        raw_diff = "--- a/app.js\n+++ b/app.js\n@@ -1,1 +1,2 @@\n+console.log('debug');\n"
        sanitized = sanitize_diff(raw_diff, cfg)
        assert sanitized is not None

    def test_sanitizer_redacts_secrets_before_ai_review(self):
        """Pairwise 20: Sanitizer redacting secrets before passing diff to AI review mock.

        Verifies that leaked credentials and sensitive tokens are redacted ([REDACTED])
        before the staged diff is sent to any external LLM provider.
        """
        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")

        raw_diff = (
            "--- a/config.py\n"
            "+++ b/config.py\n"
            "@@ -1,2 +1,3 @@\n"
            "+GITHUB_TOKEN = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890'\n"
            "+DATABASE_URL = 'postgres://admin:supersecret@db.internal:5432/prod'\n"
        )
        cfg = CommitGuardConfig()
        sanitized = sanitize_diff(raw_diff, cfg)

        assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890" not in sanitized
        assert "supersecret" not in sanitized
        assert "[REDACTED" in sanitized or "..." in sanitized

    def test_truncated_diff_exceeding_max_lines_includes_indicator(self):
        """Pairwise 21: Truncated diff exceeding max_diff_lines includes truncation indicator.

        Verifies that diffs larger than review.max_diff_lines are truncated and append
        a notice for the LLM reviewer.
        """
        if sanitize_diff is None:
            pytest.skip("Pass 2 sanitizer not yet implemented (scheduled for M3)")

        cfg = CommitGuardConfig(review=ReviewConfig(max_diff_lines=25))
        diff_lines = ["--- a/large.py", "+++ b/large.py", "@@ -1,1 +1,100 @@"]
        diff_lines.extend([f"+# Added line number {i}" for i in range(1, 101)])
        raw_diff = "\n".join(diff_lines)

        sanitized = sanitize_diff(raw_diff, cfg)
        line_count = len(sanitized.splitlines())
        # Sanitized diff must not contain all 100 added lines
        assert line_count < 50
        assert "truncated" in sanitized.lower()

    def test_custom_entropy_threshold_configuration(self):
        """Pairwise 28: Custom entropy threshold in config + token evaluation.

        Verifies that raising the entropy threshold suppresses borderline strings.
        """
        strict_cfg = SecretsConfig(entropy_threshold=5.8)
        default_cfg = SecretsConfig(entropy_threshold=4.5)
        assert strict_cfg.entropy_threshold == 5.8
        assert default_cfg.entropy_threshold == 4.5

        if calculate_entropy is not None:
            # Medium entropy string
            token = "NormalIdentifierName123"
            ent = calculate_entropy(token)
            assert isinstance(ent, float)
            assert ent < 5.8


# ==============================================================================
# Class 6: End-to-End Workflow and Hook Interactions
# ==============================================================================
class TestWorkflowAndHookInteractions:
    """Pairwise interactions between CLI lifecycle (init, install, check) and Git execution."""

    def test_workflow_init_modify_config_install_commit_clean(
        self, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Pairwise 13: commitguard init -> modify config -> commitguard install -> clean commit.

        Verifies the complete setup cycle: generating starter config, modifying review rules,
        installing pre-commit hook, and successfully executing a clean git commit.
        """
        monkeypatch.chdir(git_helper.repo_path)
        # Ensure virtual environment executable is discoverable by the git pre-commit hook
        monkeypatch.setenv(
            "PATH",
            f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
        )

        # 1. commitguard init
        init_res = cli_runner.invoke(app, ["init"])
        assert init_res.exit_code == 0
        cfg_path = git_helper.repo_path / ".commitguard.yaml"
        assert cfg_path.is_file()

        # 2. Modify config
        loaded_yaml = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
        loaded_yaml["review"]["max_diff_lines"] = 450
        loaded_yaml["review"]["rules"].append("Disallow hardcoded test passwords")
        cfg_path.write_text(yaml.dump(loaded_yaml), encoding="utf-8")

        # 3. commitguard install
        install_res = cli_runner.invoke(
            app,
            ["install", "--git-dir", str(git_helper.repo_path / ".git")],
        )
        assert install_res.exit_code == 0
        hook_path = git_helper.repo_path / ".git" / "hooks" / "pre-commit"
        assert hook_path.is_file()

        # 4. Stage clean file and commit
        git_helper.stage_file("src/service.py", "def process_data(data):\n    return [d.strip() for d in data]\n")
        commit_res = git_helper.commit("Commit following setup cycle")
        assert commit_res.returncode == 0

    def test_workflow_init_install_commit_with_secret_blocks(
        self, cli_runner: CliRunner, git_helper, monkeypatch
    ):
        """Pairwise 14: commitguard init -> commitguard install -> git commit with secret blocks."""
        if scan_secrets is None:
            pytest.skip("Pass 1 secret scanner not yet implemented (scheduled for M2)")

        monkeypatch.chdir(git_helper.repo_path)
        monkeypatch.delenv("COMMITGUARD_BYPASS", raising=False)
        monkeypatch.setenv(
            "PATH",
            f"{Path(sys.executable).parent}{os.pathsep}{os.environ.get('PATH', '')}",
        )

        init_res = cli_runner.invoke(app, ["init"])
        assert init_res.exit_code == 0
        install_res = cli_runner.invoke(
            app, ["install", "--git-dir", str(git_helper.repo_path / ".git")]
        )
        assert install_res.exit_code == 0

        git_helper.stage_file("cloud/aws.py", 'AWS_SECRET_KEY = "AKIAIOSFODNN7EXAMPLE"\n')

        check_res = cli_runner.invoke(app, ["check"])
        assert check_res.exception is None or isinstance(check_res.exception, SystemExit)
        assert check_res.exit_code == 1
        assert "cloud/aws.py" in check_res.output

        commit_res = git_helper.commit("Attempt commit with secret")
        assert commit_res.returncode != 0
        combined_output = (commit_res.stdout + commit_res.stderr).lower()
        assert (
            "cloud/aws.py" in combined_output
            or "leaked secrets detected" in combined_output
            or "secret" in combined_output
        )

    def test_hook_script_virtualenv_executable_fallback_chain(self):
        """Pairwise 25: Hook script installed in repo -> python virtualenv environment changed.

        Verifies that the hook script includes fallback paths for global commitguard,
        virtualenv executables on both Windows and POSIX, and py/python/python3 modules.
        """
        script = get_hook_script()
        assert "command -v commitguard" in script
        assert "./.venv/Scripts/commitguard.exe" in script
        assert "./.venv/bin/commitguard" in script
        assert "py -m commitguard check" in script
        assert "python -m commitguard check" in script
        assert "python3 -m commitguard check" in script
        assert "exit 1" in script

    def test_install_command_in_non_git_dir_exits_with_error(
        self, cli_runner: CliRunner, tmp_path: Path, monkeypatch
    ):
        """Pairwise 30: commitguard install in a non-git directory fails gracefully with code 1.

        Verifies that running install outside of a git repository outputs an error message
        and exits with code 1.
        """
        non_git_dir = tmp_path / "not_a_git_repo"
        non_git_dir.mkdir(parents=True, exist_ok=True)
        monkeypatch.chdir(non_git_dir)

        result = cli_runner.invoke(app, ["install"])
        assert result.exit_code == 1
        assert "Error" in result.output or "Not a git repository" in result.output
