"""Rich console utilities, badges, tables, and panels for CommitGuard."""

from typing import List, Optional, Union
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich import box

from commitguard.models import Severity, SecretFinding, ReviewFinding

console = Console()


def get_severity_badge(severity: Union[Severity, str]) -> str:
    """Format a styled Rich severity badge."""
    sev = severity if isinstance(severity, Severity) else Severity(str(severity).upper())
    if sev == Severity.CRITICAL:
        return "[bold white on red] CRITICAL [/]"
    elif sev == Severity.WARNING:
        return "[bold black on yellow] WARNING  [/]"
    elif sev == Severity.INFO:
        return "[bold white on blue]   INFO   [/]"
    return f"[bold]{sev.value}[/]"


def render_secrets_table(secrets: List[SecretFinding]) -> None:
    """Render a structured alert table for leaked secrets detected in Pass 1."""
    table = Table(
        title="[bold red]🚨 Pass 1: Leaked Secrets Detected (Commit Blocked)[/]",
        box=box.ROUNDED,
        header_style="bold red",
        show_header=True,
    )
    table.add_column("File", style="cyan", no_wrap=True)
    table.add_column("Line", style="magenta", justify="right")
    table.add_column("Secret Type", style="yellow")
    table.add_column("Masked Preview", style="red")

    for s in secrets:
        table.add_row(s.file, str(s.line), s.secret_type, s.masked_value)

    console.print()
    console.print(table)
    console.print()


def render_findings_table(findings: List[ReviewFinding]) -> None:
    """Render a structured table for AI code review findings in Pass 2."""
    table = Table(
        title="[bold cyan]🤖 Pass 2: AI Code Review Findings[/]",
        box=box.ROUNDED,
        header_style="bold cyan",
        show_header=True,
    )
    table.add_column("Severity", justify="center", no_wrap=True)
    table.add_column("Category", style="yellow", no_wrap=True)
    table.add_column("Location", style="cyan", no_wrap=True)
    table.add_column("Finding & Suggested Fix")

    for f in findings:
        loc = f"{f.file}:{f.line}" if f.line > 0 else f.file
        badge = get_severity_badge(f.severity)
        content = f"[bold]{f.message}[/]"
        if f.suggested_fix:
            content += f"\n[dim italic]Fix: {f.suggested_fix}[/]"
        table.add_row(badge, f.category.value, loc, content)

    console.print()
    console.print(table)
    console.print()


def render_pass_panel(
    title: str = "CommitGuard Passed",
    message: str = "All security and AI review checks passed cleanly.",
) -> None:
    """Render a green panel indicating that checks passed."""
    panel = Panel(
        Text(f"✔ {message}", style="bold green"),
        title=f"[bold green]{title}[/]",
        border_style="green",
        box=box.ROUNDED,
    )
    console.print(panel)


def render_block_panel(
    title: str = "Commit Blocked by CommitGuard",
    message: str = "Please resolve the critical issues before committing.\nTo bypass checks if necessary, use: git commit --no-verify or commitguard check --bypass",
) -> None:
    """Render a red panel indicating that the commit was blocked."""
    panel = Panel(
        Text(f"✖ {message}", style="bold red"),
        title=f"[bold red]{title}[/]",
        border_style="red",
        box=box.ROUNDED,
    )
    console.print(panel)


def render_bypass_notice() -> None:
    """Render a warning notification when bypass is active."""
    console.print(
        "[bold yellow]commitguard: Bypass active (--bypass or COMMITGUARD_BYPASS=1). Skipping checks.[/]"
    )
