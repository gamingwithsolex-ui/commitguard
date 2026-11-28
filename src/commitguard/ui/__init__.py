"""UI components and console formatting for CommitGuard."""

from commitguard.ui.console import (
    console,
    get_severity_badge,
    render_secrets_table,
    render_findings_table,
    render_pass_panel,
    render_block_panel,
    render_bypass_notice,
)

__all__ = [
    "console",
    "get_severity_badge",
    "render_secrets_table",
    "render_findings_table",
    "render_pass_panel",
    "render_block_panel",
    "render_bypass_notice",
]
