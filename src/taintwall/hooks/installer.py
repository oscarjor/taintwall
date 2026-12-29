"""Zero-friction hook & config installers for Claude Code, Cursor, Codex, Gemini CLI, Git, and GitHub Actions."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Literal

HookTarget = Literal[
    "claude-code",
    "cursor",
    "codex",
    "gemini-cli",
    "git-pre-commit",
    "github-action",
]


def install_hook(
    *,
    target: HookTarget,
    repo_path: str | Path = ".",
    output_path: str | Path | None = None,
) -> Path:
    """Install or generate TaintWall hook configuration for the requested platform."""
    repo = Path(repo_path).resolve()

    if target == "claude-code":
        dest = Path(output_path) if output_path else repo / ".claude" / "settings.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        existing: dict[str, object] = {}
        if dest.exists():
            try:
                loaded = json.loads(dest.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except json.JSONDecodeError:
                existing = {}
        hooks_cfg = {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "taintwall hook check --claude-pre-tool-stdin",
                        }
                    ],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "taintwall hook check --claude-post-tool-stdin",
                        }
                    ],
                }
            ],
        }
        existing["hooks"] = hooks_cfg
        dest.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
        return dest

    if target == "cursor":
        dest = Path(output_path) if output_path else repo / ".cursor" / "mcp.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        cfg = {
            "mcpServers": {
                "taintwall": {
                    "command": "taintwall",
                    "args": ["mcp", "serve", "--db", ".taintwall/taintwall.db"],
                }
            }
        }
        dest.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        return dest

    if target == "codex":
        dest = Path(output_path) if output_path else repo / ".codex" / "config.toml"
        dest.parent.mkdir(parents=True, exist_ok=True)
        toml_body = (
            "[mcp_servers.taintwall]\n"
            'command = "taintwall"\n'
            'args = ["mcp", "serve", "--db", ".taintwall/taintwall.db"]\n'
        )
        dest.write_text(toml_body, encoding="utf-8")
        return dest

    if target == "gemini-cli":
        dest = Path(output_path) if output_path else repo / ".gemini" / "settings.json"
        dest.parent.mkdir(parents=True, exist_ok=True)
        gemini_cfg: dict[str, object] = {
            "mcpServers": {
                "taintwall": {
                    "command": "taintwall",
                    "args": ["mcp", "serve", "--db", ".taintwall/taintwall.db"],
                }
            },
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "*",
                        "command": "taintwall hook check --claude-pre-tool-stdin",
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "*",
                        "command": "taintwall hook check --claude-post-tool-stdin",
                    }
                ],
            },
        }
        dest.write_text(json.dumps(gemini_cfg, indent=2) + "\n", encoding="utf-8")
        return dest

    if target == "git-pre-commit":
        dest = Path(output_path) if output_path else repo / ".git" / "hooks" / "pre-commit"
        dest.parent.mkdir(parents=True, exist_ok=True)
        script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "# Installed by TaintWall — scan staged skills, prompts, and MCP configs\n"
            "taintwall hook check --scan-staged\n"
        )
        dest.write_text(script, encoding="utf-8")
        mode = os.stat(dest).st_mode
        os.chmod(dest, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return dest

    if target == "github-action":
        dest = (
            Path(output_path)
            if output_path
            else repo / ".github" / "workflows" / "taintwall-scan.yml"
        )
        dest.parent.mkdir(parents=True, exist_ok=True)
        wf = (
            "name: TaintWall Skill & MCP Security Scan\n\n"
            "on:\n"
            "  push:\n"
            "    branches: [main]\n"
            "  pull_request:\n\n"
            "jobs:\n"
            "  taintwall:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: oscarjor/taintwall@main\n"
            "        with:\n"
            '          path: "."\n'
        )
        dest.write_text(wf, encoding="utf-8")
        return dest

    raise ValueError(f"Unsupported hook target: {target}")
