"""Coding-agent hooks (Claude Code, Cursor, Codex, Gemini CLI, Git pre-commit)."""

from __future__ import annotations

from taintwall.hooks.installer import install_hook
from taintwall.hooks.runner import (
    run_claude_post_tool_hook,
    run_claude_pre_tool_hook,
    run_staged_scan_hook,
)

__all__ = [
    "install_hook",
    "run_claude_post_tool_hook",
    "run_claude_pre_tool_hook",
    "run_staged_scan_hook",
]
