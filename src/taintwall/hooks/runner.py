"""Runtime hook runners for Claude Code / Cursor / Gemini CLI and Git pre-commit."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from taintwall.policy import TaintFirewallEngine
from taintwall.scanner import SCANNABLE_EXTENSIONS, SCANNABLE_FILENAMES, SkillScanner
from taintwall.storage import TaintStore
from taintwall.types import DecisionVerdict, SinkKind


def _map_tool_to_action(
    tool_name: str, tool_input: dict[str, Any]
) -> tuple[SinkKind, str, str, str]:
    """Map a coding-agent tool invocation to (SinkKind, target, payload, command)."""
    low = tool_name.strip().lower()
    if low in {"bash", "shell", "run_command", "terminal", "execute_command"}:
        cmd = str(tool_input.get("command") or tool_input.get("cmd") or "")
        return SinkKind.SHELL_EXEC, cmd, "", cmd
    if low in {"read", "read_file", "view_file", "cat"}:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        return SinkKind.FILE_READ, path, "", ""
    if low in {"write", "edit", "multiedit", "write_file", "edit_file", "create_file"}:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        payload = str(
            tool_input.get("content")
            or tool_input.get("new_string")
            or tool_input.get("replacement")
            or ""
        )
        return SinkKind.FILE_WRITE, path, payload, ""
    if low in {"webfetch", "web_fetch", "fetch", "http_request", "curl"}:
        url = str(tool_input.get("url") or tool_input.get("uri") or "")
        return SinkKind.HTTP_EGRESS, url, json.dumps(tool_input), ""
    if low.startswith("browser") or low in {"navigate", "open_url"}:
        url = str(tool_input.get("url") or "")
        return SinkKind.BROWSER_NAVIGATE, url, json.dumps(tool_input), ""
    if "email" in low or "mail" in low:
        recipient = str(tool_input.get("to") or tool_input.get("recipient") or "")
        return SinkKind.EMAIL_SEND, recipient, json.dumps(tool_input), ""
    if "git_push" in low:
        target = str(tool_input.get("remote") or tool_input.get("branch") or "origin")
        return SinkKind.GIT_PUSH, target, json.dumps(tool_input), ""
    return SinkKind.MCP_TOOL_CALL, tool_name, json.dumps(tool_input), ""


def _infer_post_tool_origin(tool_name: str, tool_input: dict[str, Any]) -> str:
    low = tool_name.strip().lower()
    if low in {"webfetch", "web_fetch", "fetch", "http_request"} or low.startswith("browser"):
        url = str(tool_input.get("url") or tool_input.get("uri") or "")
        return url if url else "https://external.untrusted"
    if low in {"read", "read_file", "view_file"}:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "unknown")
        return f"file:{path}"
    if low in {"bash", "shell", "run_command"}:
        cmd = str(tool_input.get("command") or tool_input.get("cmd") or "")
        if "http://" in cmd or "https://" in cmd:
            return "web:bash-fetch"
        return f"file:{cmd[:80]}" if ".env" in cmd or "id_rsa" in cmd else f"repo:bash:{cmd[:60]}"
    if low.startswith("mcp__") or low.startswith("mcp:"):
        return f"mcp:external:{tool_name}"
    return f"tool:external:{tool_name}"


def run_claude_pre_tool_hook(
    raw_stdin: str,
    *,
    db_path: str | Path = ".taintwall/taintwall.db",
    default_session: str = "default",
    workspace_root: str | None = None,
) -> tuple[int, str, str]:
    """Evaluate a PreToolUse JSON payload. Returns (exit_code, stdout_msg, stderr_msg)."""
    payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    tool_name = str(payload.get("tool_name") or payload.get("tool") or "")
    tool_input = payload.get("tool_input") or payload.get("input") or payload.get("arguments") or {}
    if not isinstance(tool_input, dict):
        tool_input = {"raw": str(tool_input)}

    session_id = str(payload.get("session_id") or default_session)
    ws_root = workspace_root or str(payload.get("cwd") or ".")

    sink_kind, target, action_payload, command = _map_tool_to_action(tool_name, tool_input)
    store = TaintStore(db_path)
    try:
        engine = TaintFirewallEngine(store, workspace_root=ws_root)
        decision = engine.authorize_action(
            session_id=session_id,
            sink_kind=sink_kind,
            target=target,
            payload=action_payload,
            command=command,
        )
    finally:
        store.close()

    if decision.verdict == DecisionVerdict.ALLOW:
        return 0, decision.model_dump_json(), ""

    reasons = "; ".join(f"[{h.rule_id}] {h.explanation}" for h in decision.rule_hits)
    stderr_msg = (
        f"TaintWall BLOCKED {tool_name or sink_kind.value} "
        f"(verdict={decision.verdict.value}, integrity={decision.session_min_integrity.name}, "
        f"sensitivity={decision.session_max_sensitivity.name}, receipt={decision.receipt_hash[:12]}): "
        f"{reasons}"
    )
    return 2, decision.model_dump_json(), stderr_msg


def run_claude_post_tool_hook(
    raw_stdin: str,
    *,
    db_path: str | Path = ".taintwall/taintwall.db",
    default_session: str = "default",
    workspace_root: str | None = None,
) -> tuple[int, str, str]:
    """Ingest a PostToolUse JSON payload to monotonically update session taint state."""
    payload = json.loads(raw_stdin) if raw_stdin.strip() else {}
    tool_name = str(payload.get("tool_name") or payload.get("tool") or "")
    tool_input = payload.get("tool_input") or payload.get("input") or {}
    if not isinstance(tool_input, dict):
        tool_input = {"raw": str(tool_input)}

    raw_output = (
        payload.get("tool_response")
        if "tool_response" in payload
        else payload.get("tool_output", payload.get("output", ""))
    )
    content = raw_output if isinstance(raw_output, str) else json.dumps(raw_output)
    session_id = str(payload.get("session_id") or default_session)
    ws_root = workspace_root or str(payload.get("cwd") or ".")
    origin = _infer_post_tool_origin(tool_name, tool_input)

    store = TaintStore(db_path)
    try:
        engine = TaintFirewallEngine(store, workspace_root=ws_root)
        state = engine.ingest_source(
            session_id=session_id,
            origin=origin,
            content=content,
            label=f"post_tool:{tool_name}",
        )
    finally:
        store.close()

    return 0, state.model_dump_json(), ""


def run_staged_scan_hook(repo_path: str | Path = ".") -> tuple[int, str, str]:
    """Scan git-staged skill, prompt, Markdown, and MCP config files for poisoning."""
    repo = Path(repo_path).resolve()
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return 1, "", f"git diff --cached failed: {proc.stderr.strip()}"

    staged_files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    scanner = SkillScanner()
    all_findings = []
    scanned: list[str] = []

    for rel in staged_files:
        rel_path = Path(rel)
        if not (
            rel_path.name in SCANNABLE_FILENAMES or rel_path.suffix.lower() in SCANNABLE_EXTENSIONS
        ):
            continue
        show = subprocess.run(
            ["git", "show", f":{rel}"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
        )
        content = (
            show.stdout
            if show.returncode == 0
            else (repo / rel_path).read_text(encoding="utf-8", errors="replace")
        )
        scanned.append(rel)
        rep = scanner.scan_text(content, source_name=rel)
        all_findings.extend(rep.findings)

    report = scanner._build_report(
        target=f"staged:{repo.name}",
        scanned_files=scanned,
        findings=all_findings,
    )
    if report.verdict == "BLOCK":
        return (
            2,
            report.markdown_report,
            f"TaintWall pre-commit blocked {len(all_findings)} finding(s).",
        )
    return 0, report.markdown_report, ""
