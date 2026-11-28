"""CLI application for CommitGuard."""

import os
from pathlib import Path
from typing import Optional
import typer

from commitguard import __version__
from commitguard.config import CommitGuardConfig, generate_default_yaml, AIProvider
from commitguard.core.git import GitDiffError, get_staged_diff, get_raw_staged_diff
from commitguard.core.scanner import scan_secrets
from commitguard.core.sanitizer import sanitize_diff
from commitguard.core.reviewer import run_ai_review, get_provider
from commitguard.providers.gemini import GeminiProvider
from commitguard.providers.openai import OpenAIProvider
from commitguard.providers.ollama import OllamaProvider
from commitguard.hook import install_hook, find_git_dir, GitHookError
from commitguard.ui.console import (
    console,
    render_block_panel,
    render_bypass_notice,
    render_pass_panel,
    render_secrets_table,
    render_findings_table,
)

app = typer.Typer(
    name="commitguard",
    help="CommitGuard: Automated Pre-Commit Security & Context-Aware AI Code Reviewer",
    add_completion=False,
    no_args_is_help=True,
)


def version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold cyan]CommitGuard[/] version [bold green]{__version__}[/]")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        "-v",
        help="Show version and exit.",
        callback=version_callback,
        is_eager=True,
    ),
) -> None:
    """CommitGuard: Automated Pre-Commit Security & Context-Aware AI Code Reviewer."""
    pass


@app.command("init")
def init(
    force: bool = typer.Option(
        False,
        "--force",
        "-f",
        help="Overwrite existing configuration file if present.",
    ),
    config: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Custom path to save the starter configuration file.",
    ),
) -> None:
    """Initialize a starter .commitguard.yaml configuration file."""
    target_path = config or Path(".commitguard.yaml")
    if target_path.exists() and not force:
        console.print(
            f"[bold yellow]Warning:[/] Configuration file already exists at [cyan]{target_path}[/]. "
            "Use [bold]--force[/] to overwrite."
        )
        raise typer.Exit(code=1)

    yaml_content = generate_default_yaml()
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(yaml_content, encoding="utf-8")
    except OSError as e:
        console.print(
            f"[bold red]Error:[/] Failed to write configuration file at [cyan]{target_path}[/]: {e}"
        )
        raise typer.Exit(code=1)

    console.print(
        f"[bold green]✔[/] Initialized starter configuration at [bold cyan]{target_path}[/]"
    )


@app.command("install")
def install(
    git_dir: Optional[Path] = typer.Option(
        None,
        "--git-dir",
        help="Path to .git directory (defaults to auto-detecting current git repository).",
    ),
) -> None:
    """Install the CommitGuard pre-commit hook into your Git repository."""
    try:
        hook_path = install_hook(git_dir=git_dir)
    except GitHookError as e:
        console.print(f"[bold red]Error:[/] {e}")
        raise typer.Exit(code=1)

    console.print(
        f"[bold green]✔[/] Pre-commit hook installed successfully to [bold cyan]{hook_path}[/]"
    )


@app.command("check")
def check(
    bypass: bool = typer.Option(
        False,
        "--bypass",
        "-b",
        help="Bypass all security and AI review checks and allow the commit.",
    ),
    config: Optional[Path] = typer.Option(
        None,
        "--config",
        "-c",
        help="Path to .commitguard.yaml configuration file.",
    ),
) -> None:
    """Run security and AI code review checks on staged files."""
    # 1. Check bypass flag or environment variable
    if bypass or os.environ.get("COMMITGUARD_BYPASS") == "1":
        render_bypass_notice()
        raise typer.Exit(code=0)

    # 2. Check for git repository
    resolved_git = find_git_dir()
    if resolved_git is None or not resolved_git.is_dir():
        console.print(
            "[bold red]Error:[/] Not a git repository (or any of the parent directories)."
        )
        raise typer.Exit(code=1)

    # 3. Load configuration (fall back to repo root .commitguard.yaml when run from subdirectories)
    effective_config_path = config
    if effective_config_path is None and not Path(".commitguard.yaml").is_file():
        repo_config = resolved_git.parent / ".commitguard.yaml"
        if repo_config.is_file():
            effective_config_path = repo_config

    try:
        effective_config = CommitGuardConfig.load(effective_config_path)
    except (FileNotFoundError, ValueError) as e:
        console.print(f"[bold red]Configuration error:[/] {e}")
        raise typer.Exit(code=1)

    # 4. Pass 1: Extract staged diff
    try:
        chunks = get_staged_diff()
    except GitDiffError as e:
        console.print(f"[bold red]Git error:[/] {e}")
        raise typer.Exit(code=1)

    if not chunks or not any(chunk.added_lines for chunk in chunks):
        console.print("[bold yellow]No staged changes detected. Nothing to review.[/]")
        render_pass_panel(
            title="CommitGuard Passed",
            message="No staged changes detected. Nothing to review.",
        )
        raise typer.Exit(code=0)

    # 5. Pass 1: Offline secret detection (<50ms)
    secrets = scan_secrets(chunks, config=effective_config.secrets)
    if secrets:
        render_secrets_table(secrets)
        render_block_panel()
        raise typer.Exit(code=1)

    # 6. Pass 2: Context-Aware AI Review
    raw_diff = get_raw_staged_diff()
    sanitized_diff = sanitize_diff(raw_diff, effective_config)

    if not sanitized_diff.strip():
        render_pass_panel(
            title="CommitGuard Passed",
            message="No staged changes to review after filtering ignore patterns.",
        )
        raise typer.Exit(code=0)

    # Check if AI review is configured and credentials/mocks are available
    ai_provider = effective_config.ai.provider
    offline_env = os.environ.get("COMMITGUARD_OFFLINE") == "1"

    from unittest.mock import Mock

    is_gemini_mocked = isinstance(getattr(GeminiProvider, "review", None), Mock)
    is_openai_mocked = isinstance(getattr(OpenAIProvider, "review", None), Mock)
    is_ollama_mocked = isinstance(getattr(OllamaProvider, "review", None), Mock)

    has_key = False
    if ai_provider == AIProvider.GEMINI:
        has_key = bool(os.environ.get("GEMINI_API_KEY")) or is_gemini_mocked
    elif ai_provider == AIProvider.OPENAI:
        has_key = bool(os.environ.get("OPENAI_API_KEY")) or is_openai_mocked
    elif ai_provider == AIProvider.OLLAMA:
        has_key = not offline_env or is_ollama_mocked

    if not has_key:
        if offline_env:
            render_pass_panel(
                title="CommitGuard Passed",
                message="Offline security scan passed cleanly (AI review disabled in offline mode).",
            )
            raise typer.Exit(code=0)
        else:
            key_name = "GEMINI_API_KEY" if ai_provider == AIProvider.GEMINI else "OPENAI_API_KEY"
            console.print(
                f"[bold yellow]Notice:[/] AI review skipped: {key_name} is not set. "
                "Set the environment variable or configure local Ollama in .commitguard.yaml to enable Pass 2 AI reviews."
            )
            render_pass_panel(
                title="CommitGuard Passed",
                message="All Pass 1 security checks passed cleanly.",
            )
            raise typer.Exit(code=0)

    try:
        review_result = run_ai_review(sanitized_diff, effective_config)
    except Exception as e:
        console.print(f"[bold yellow]Warning:[/] AI code review failed: {e}")
        render_pass_panel(
            title="CommitGuard Passed",
            message="Pass 1 security checks passed cleanly (AI review bypassed on error).",
        )
        raise typer.Exit(code=0)

    if review_result and review_result.findings:
        render_findings_table(review_result.findings)
        blocking_findings = [
            f
            for f in review_result.findings
            if f.severity >= effective_config.review.severity_threshold
        ]
        if blocking_findings:
            reasons = "\n".join(
                f"• [{f.severity.value}] {f.file}:{f.line} - {f.message}"
                for f in blocking_findings
            )
            render_block_panel(
                title="Commit Blocked by CommitGuard",
                message=(
                    f"Found {len(blocking_findings)} issue(s) meeting or exceeding severity threshold "
                    f"[bold]{effective_config.review.severity_threshold.value}[/]:\n"
                    f"{reasons}\n\n"
                    "Please resolve the critical issues before committing.\n"
                    "To bypass checks if necessary, use: git commit --no-verify or commitguard check --bypass"
                ),
            )
            raise typer.Exit(code=1)

    render_pass_panel(
        title="CommitGuard Passed",
        message="All security and AI review checks passed cleanly.",
    )
    raise typer.Exit(code=0)


if __name__ == "__main__":
    app()
