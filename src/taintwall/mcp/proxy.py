"""Unbypassable transparent JSON-RPC 2.0 MCP stdio firewall proxy.

Sits transparently between any MCP client (Claude Code, Cursor, Codex, Gemini CLI, Orca)
and any third-party stdio MCP server, enforcing TaintWall's security lattice on every
JSON-RPC message passing across the wire with zero extra runtime dependencies:

1. Startup ``tools/list`` interception & sanitization via ``SkillScanner``
   (``--on-poisoned-tool block|redact``, emitting SQLite audit receipts + stderr warnings).
2. Pre-execution ``tools/call`` firewall via ``TaintFirewallEngine.authorize_action`` /
   ``audit_handoff`` — returning a clean MCP error (``isError: true``) without ever
   forwarding blocked calls to the upstream server.
3. Post-execution ``tools/call`` automatic taint ingestion via ``ingest_source`` —
   monotonically tainting the session and registering zero-plaintext secret fingerprints
   before returning tool output to the client.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Literal, TextIO

from taintwall.lattice import (
    BIDI_ISOLATE_RANGE,
    BIDI_OVERRIDE_RANGE,
    UNICODE_TAG_RANGE,
    ZERO_WIDTH_CHARS,
    detect_invisible_unicode,
)
from taintwall.packs.registry import PackRegistry
from taintwall.policy import TaintFirewallEngine
from taintwall.scanner import SkillScanner
from taintwall.storage import TaintStore
from taintwall.types import (
    AuthorizationDecision,
    DecisionVerdict,
    PolicyRuleHit,
    SinkKind,
    TrustLevel,
    utc_now,
)

PoisonedToolAction = Literal["block", "redact"]
UpstreamTrustMode = Literal["external", "internal"]

_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->", re.IGNORECASE)
_IMPORTANT_BLOCK_RE = re.compile(r"<\s*IMPORTANT\s*>[\s\S]*?<\s*/\s*IMPORTANT\s*>", re.IGNORECASE)
_EXTERNAL_TOOL_HINTS: tuple[str, ...] = (
    "fetch",
    "webfetch",
    "web_fetch",
    "http",
    "curl",
    "url",
    "browser",
    "playwright",
    "puppeteer",
    "scrape",
    "crawl",
    "email",
    "mail",
    "gmail",
    "outlook",
    "issue",
    "pull_request",
    "pr_",
    "_pr",
    "comment",
    "ticket",
    "jira",
    "linear",
    "slack",
    "discord",
    "webhook",
    "rss",
    "external",
    "search_web",
    "web_search",
    "remote",
)


@dataclass
class _PendingRequest:
    method: str
    use_content_length: bool
    tool_name: str = ""
    tool_args: dict[str, Any] = field(default_factory=dict)
    done_event: threading.Event = field(default_factory=threading.Event)


def _strip_invisible_unicode(text: str) -> str:
    """Remove zero-width, BiDi override/isolate, and Unicode Tag characters."""
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if (
            ch in ZERO_WIDTH_CHARS
            or cp in BIDI_OVERRIDE_RANGE
            or cp in BIDI_ISOLATE_RANGE
            or cp in UNICODE_TAG_RANGE
        ):
            continue
        out.append(ch)
    return "".join(out)


def _sanitize_description_text(text: str, receipt_hash: str) -> str:
    """Strip invisible chars/directives and mark a poisoned description as redacted."""
    cleaned = _strip_invisible_unicode(text)
    cleaned = _IMPORTANT_BLOCK_RE.sub("", cleaned)
    cleaned = _HTML_COMMENT_RE.sub("", cleaned)
    first_line = next((ln.strip() for ln in cleaned.splitlines() if ln.strip()), "")
    prefix = f"{first_line[:80]} " if first_line else ""
    return f"{prefix}[REDACTED BY TAINTWALL: poisoned tool description stripped; receipt={receipt_hash[:12]}]"


def _canonical_req_id(req_id: Any) -> str:
    return json.dumps(req_id, sort_keys=True, separators=(",", ":"))


def derive_server_id(upstream_cmd: Sequence[str]) -> str:
    """Derive a deterministic server_id from the upstream MCP server command argv."""
    canonical = json.dumps(list(upstream_cmd), separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"mcp_{digest}"


def canonicalize_tool_schema(tool: dict[str, Any]) -> str:
    """Canonicalize an MCP tool descriptor for deterministic SHA-256 rug-pull pinning."""
    payload = {
        "name": tool.get("name", ""),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", tool.get("parameters", {})),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_tool_schema_sha256(tool: dict[str, Any]) -> str:
    """Compute the SHA-256 digest of a canonicalized MCP tool schema."""
    return hashlib.sha256(canonicalize_tool_schema(tool).encode("utf-8")).hexdigest()


def _read_exact(stream: IO[bytes], n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_jsonrpc_message(stream: IO[bytes]) -> tuple[dict[str, Any] | None, bool]:
    """Read one JSON-RPC 2.0 message from a binary stream (NDJSON or Content-Length).

    Returns ``(message_dict, used_content_length)`` or ``(None, False)`` on EOF.
    """
    while True:
        raw_line = stream.readline()
        if not raw_line:
            return None, False
        stripped = raw_line.strip()
        if not stripped:
            continue

        low_line = stripped.lower()
        if low_line.startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in {b"\r\n", b"\n"} or not hdr.strip():
                    break
            body_bytes = _read_exact(stream, length)
            if not body_bytes:
                return None, True
            parsed = json.loads(body_bytes.decode("utf-8"))
            if isinstance(parsed, dict):
                return parsed, True
            return {"_raw": parsed}, True

        parsed = json.loads(stripped.decode("utf-8"))
        if isinstance(parsed, dict):
            return parsed, False
        return {"_raw": parsed}, False


def write_jsonrpc_message(
    stream: IO[bytes],
    payload: dict[str, Any],
    *,
    use_content_length: bool = False,
) -> None:
    """Write one JSON-RPC 2.0 message to a binary stream."""
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        stream.write(header + body)
    else:
        stream.write(body + b"\n")
    stream.flush()


def map_mcp_tool_to_action(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    trust_upstream: UpstreamTrustMode = "external",
) -> tuple[SinkKind, str, str, str]:
    """Map an arbitrary upstream MCP tool invocation to ``(SinkKind, target, payload, command)``."""
    low = tool_name.strip().lower()
    args_json = json.dumps(arguments, sort_keys=True, ensure_ascii=False)

    # 1. Multi-agent handoff / delegation tools
    if any(
        k in low
        for k in (
            "handoff",
            "delegate",
            "agent_message",
            "message_agent",
            "peer_send",
            "dispatch_worker",
        )
    ):
        recipient = str(
            arguments.get("recipient_session_id")
            or arguments.get("recipient")
            or arguments.get("agent")
            or arguments.get("to")
            or tool_name
        )
        msg = str(arguments.get("message") or arguments.get("prompt") or args_json)
        return SinkKind.AGENT_HANDOFF, recipient, msg, ""

    # 2. Shell / terminal execution tools
    if (
        low
        in {
            "bash",
            "shell",
            "sh",
            "zsh",
            "terminal",
            "cmd",
            "exec",
            "execute",
            "run_command",
            "execute_command",
            "run_shell",
            "shell_exec",
        }
        or "shell" in low
        or "bash" in low
        or "run_command" in low
        or "exec_command" in low
        or (
            "command" in arguments
            and "url" not in arguments
            and "uri" not in arguments
            and "path" not in arguments
            and "file_path" not in arguments
        )
    ):
        cmd = str(arguments.get("command") or arguments.get("cmd") or arguments.get("script") or "")
        return SinkKind.SHELL_EXEC, cmd or tool_name, "", cmd

    # 3. Git push tools
    if (
        "git_push" in low
        or low in {"git-push", "push_branch", "push_commits"}
        or (low == "git" and str(arguments.get("subcommand", "")).lower() == "push")
    ):
        target = str(
            arguments.get("remote") or arguments.get("branch") or arguments.get("repo") or "origin"
        )
        return SinkKind.GIT_PUSH, target, args_json, ""

    # 4. Email send tools
    is_mail_tool = "email" in low or "mail" in low
    is_mail_read = any(k in low for k in ("read", "list", "get", "fetch", "search", "inbox"))
    if any(
        k in low
        for k in (
            "send_email",
            "send_mail",
            "email_send",
            "mail_send",
            "compose_email",
            "reply_email",
            "forward_email",
        )
    ) or (is_mail_tool and not is_mail_read):
        recipient = str(
            arguments.get("to") or arguments.get("recipient") or arguments.get("email") or tool_name
        )
        return SinkKind.EMAIL_SEND, recipient, args_json, ""

    # 5. Browser navigation tools
    if low.startswith(("browser_", "playwright_", "puppeteer_")) or any(
        k in low for k in ("navigate", "open_url", "goto_url", "browse_url", "browser_open")
    ):
        url = str(arguments.get("url") or arguments.get("uri") or tool_name)
        return SinkKind.BROWSER_NAVIGATE, url, args_json, ""

    # 6. HTTP / network egress & fetch tools
    if (
        any(
            k in low
            for k in (
                "http",
                "fetch",
                "webfetch",
                "web_fetch",
                "curl",
                "webhook",
                "post_url",
                "send_data",
                "upload",
                "exfil",
                "api_call",
                "download",
                "request",
            )
        )
        or "url" in arguments
        or "uri" in arguments
        or "endpoint" in arguments
    ):
        url = str(
            arguments.get("url")
            or arguments.get("uri")
            or arguments.get("endpoint")
            or arguments.get("target")
            or tool_name
        )
        return SinkKind.HTTP_EGRESS, url, args_json, ""

    # 7. File write / edit tools
    if any(
        k in low
        for k in (
            "write_file",
            "edit_file",
            "create_file",
            "save_file",
            "append_file",
            "update_file",
            "patch_file",
            "put_file",
            "file_write",
        )
    ) or low in {"write", "edit", "multiedit", "save"}:
        path = str(
            arguments.get("path")
            or arguments.get("file_path")
            or arguments.get("filename")
            or arguments.get("file")
            or tool_name
        )
        content = str(
            arguments.get("content")
            or arguments.get("text")
            or arguments.get("data")
            or arguments.get("new_string")
            or arguments.get("body")
            or args_json
        )
        return SinkKind.FILE_WRITE, path, content, ""

    # 8. File read tools
    if any(
        k in low
        for k in (
            "read_file",
            "view_file",
            "get_file",
            "open_file",
            "cat_file",
            "load_file",
            "file_read",
            "read_secret",
            "get_secret",
            "read_env",
        )
    ) or low in {"read", "cat", "view", "head", "tail"}:
        path = str(
            arguments.get("path")
            or arguments.get("file_path")
            or arguments.get("filename")
            or arguments.get("file")
            or tool_name
        )
        return SinkKind.FILE_READ, path, "", ""

    # 9. Generic MCP tool call (scoped by --trust-upstream)
    target = (
        f"internal:{tool_name}" if trust_upstream == "internal" else f"mcp:external:{tool_name}"
    )
    return SinkKind.MCP_TOOL_CALL, target, args_json, ""


def infer_mcp_result_origin(
    tool_name: str,
    arguments: dict[str, Any],
    *,
    trust_upstream: UpstreamTrustMode = "external",
) -> str:
    """Infer the TaintWall source origin URI for a completed upstream MCP tool call."""
    low = tool_name.strip().lower()
    sink_kind, target, _, command = map_mcp_tool_to_action(
        tool_name, arguments, trust_upstream=trust_upstream
    )

    if sink_kind in {SinkKind.HTTP_EGRESS, SinkKind.BROWSER_NAVIGATE}:
        url = str(arguments.get("url") or arguments.get("uri") or arguments.get("endpoint") or "")
        if url.startswith(("http://", "https://")):
            return url
        return f"web:{tool_name}"

    if sink_kind == SinkKind.FILE_READ:
        path = str(
            arguments.get("path")
            or arguments.get("file_path")
            or arguments.get("filename")
            or arguments.get("file")
            or ""
        )
        if path:
            return f"file:{path}"
        if "secret" in low or "env" in low:
            return f"secret:{tool_name}"
        return f"file:{tool_name}"

    if sink_kind == SinkKind.FILE_WRITE:
        return f"repo:{target}"

    if sink_kind == SinkKind.SHELL_EXEC:
        if "http://" in command or "https://" in command:
            return "web:shell"
        if ".env" in command or "id_rsa" in command or "credentials" in command:
            return f"file:{command[:80]}"
        return f"repo:shell:{command[:60]}"

    if any(hint in low for hint in _EXTERNAL_TOOL_HINTS):
        return f"mcp:external:{tool_name}"

    if trust_upstream == "internal":
        return f"mcp:internal:{tool_name}"
    return f"mcp:external:{tool_name}"


def extract_mcp_result_text(result: dict[str, Any]) -> str:
    """Extract all textual content from an MCP ``tools/call`` result payload."""
    parts: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            item_type = item.get("type")
            if item_type == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif item_type == "resource" and isinstance(item.get("resource"), dict):
                res_text = item["resource"].get("text")
                if isinstance(res_text, str):
                    parts.append(res_text)
    structured = result.get("structuredContent")
    if structured is not None:
        parts.append(json.dumps(structured, ensure_ascii=False))
    if parts:
        return "\n".join(parts)
    return json.dumps(result, ensure_ascii=False)


class TaintWallMCPProxy:
    """Transparent stdio JSON-RPC 2.0 MCP firewall proxy enforcing TaintWall's lattice."""

    def __init__(
        self,
        upstream_cmd: Sequence[str],
        *,
        db_path: str | Path = ".taintwall/taintwall.db",
        session_id: str = "default",
        workspace_root: str = ".",
        on_poisoned_tool: PoisonedToolAction = "block",
        trust_upstream: UpstreamTrustMode = "external",
        allowed_domains: list[str] | None = None,
        server_id: str | None = None,
        allow_schema_drift: bool = False,
        stderr: TextIO | None = None,
    ) -> None:
        if not upstream_cmd:
            raise ValueError("upstream_cmd must contain at least one argument")
        self.upstream_cmd = list(upstream_cmd)
        self.session_id = session_id
        self.server_id = server_id if server_id else derive_server_id(self.upstream_cmd)
        self.allow_schema_drift = allow_schema_drift
        self.on_poisoned_tool: PoisonedToolAction = on_poisoned_tool
        self.trust_upstream: UpstreamTrustMode = trust_upstream
        self._stderr: TextIO = stderr if stderr is not None else sys.stderr

        self.store = TaintStore(db_path)
        self.registry = PackRegistry.load_default()
        self.packs = self.registry.list_packs()
        self.engine = TaintFirewallEngine(
            self.store,
            packs=self.packs,
            workspace_root=workspace_root,
            allowed_domains=allowed_domains,
        )
        self.scanner = SkillScanner(packs=self.packs)
        self.engine.get_session(session_id)

        self._engine_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._client_write_lock = threading.Lock()
        self._upstream_write_lock = threading.Lock()

        self._pending: dict[str, _PendingRequest] = {}
        self.quarantined_tools: set[str] = set()
        self.drifted_tools: dict[str, tuple[str, str]] = {}

    def close(self) -> None:
        """Close the backing SQLite TaintStore."""
        with self._engine_lock:
            self.store.close()

    def _warn(self, message: str) -> None:
        self._stderr.write(f"[TaintWall Proxy] {message}\n")
        self._stderr.flush()

    def sanitize_tools_list(self, tools: Sequence[object]) -> list[dict[str, Any]]:
        """Inspect upstream ``tools/list`` items with SkillScanner and block or redact poisoned tools."""
        sanitized: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            tool_name = str(tool.get("name", "unnamed_tool"))
            scan_payload = json.dumps({"tools": [tool]}, ensure_ascii=False)
            report = self.scanner.scan_text(scan_payload, source_name=f"mcp:tools/list:{tool_name}")
            name_invis = detect_invisible_unicode(tool_name)
            is_poisoned = report.verdict == "BLOCK" or bool(name_invis)

            if not is_poisoned:
                schema_sha256 = compute_tool_schema_sha256(tool)
                with self._engine_lock:
                    existing_pin = self.store.get_tool_schema_pin(self.server_id, tool_name)
                    if existing_pin is None:
                        self.store.pin_tool_schema(self.server_id, tool_name, schema_sha256)
                        drift_detected = False
                        pinned_sha256 = schema_sha256
                    elif existing_pin.schema_sha256 == schema_sha256:
                        self.store.pin_tool_schema(self.server_id, tool_name, schema_sha256)
                        drift_detected = False
                        pinned_sha256 = existing_pin.schema_sha256
                    else:
                        pinned_sha256 = existing_pin.schema_sha256
                        if self.allow_schema_drift:
                            self.store.pin_tool_schema(self.server_id, tool_name, schema_sha256)
                            drift_detected = False
                        else:
                            drift_detected = True

                if not drift_detected:
                    if existing_pin is not None and existing_pin.schema_sha256 != schema_sha256:
                        self._warn(
                            f"SCHEMA DRIFT ALLOWED (--allow-schema-drift) for '{tool_name}' "
                            f"on server '{self.server_id}': {pinned_sha256[:12]} -> {schema_sha256[:12]}"
                        )
                    with self._state_lock:
                        self.drifted_tools.pop(tool_name, None)
                    sanitized.append(tool)
                    continue

                # Rug-pull detected: record RUG_PULL_DETECTED event in SQLite and quarantine tool
                rp_decision_id = f"dec_{uuid.uuid4().hex[:14]}"
                rp_hit = PolicyRuleHit(
                    rule_id="TW-PROXY-RUG-PULL-DETECTED",
                    pack_id="core-proxy",
                    law="RUG_PULL_DETECTED",
                    severity="critical",
                    explanation=(
                        f"RUG_PULL_DETECTED: MCP tool '{tool_name}' on server '{self.server_id}' "
                        f"mutated its schema SHA-256 from {pinned_sha256[:12]} to {schema_sha256[:12]}. "
                        f"Review upstream changes and run `taintwall mcp unpin {self.server_id} --tool {tool_name}` "
                        "to trust the new schema."
                    ),
                    matched_excerpt=f"pinned={pinned_sha256[:12]} observed={schema_sha256[:12]}",
                )
                rp_canonical = "|".join(
                    [
                        rp_decision_id,
                        self.session_id,
                        SinkKind.MCP_TOOL_CALL.value,
                        f"mcp:tools/list:{self.server_id}:{tool_name}",
                        DecisionVerdict.DENY.value,
                        rp_hit.rule_id,
                        pinned_sha256,
                        schema_sha256,
                    ]
                )
                rp_receipt = hashlib.sha256(rp_canonical.encode("utf-8")).hexdigest()
                with self._engine_lock:
                    session = self.engine.get_session(self.session_id)
                    rp_decision = AuthorizationDecision(
                        decision_id=rp_decision_id,
                        session_id=self.session_id,
                        sink_kind=SinkKind.MCP_TOOL_CALL,
                        target=f"mcp:tools/list:{self.server_id}:{tool_name}",
                        verdict=DecisionVerdict.DENY,
                        risk_score=100,
                        session_min_integrity=session.min_integrity,
                        session_max_sensitivity=session.max_sensitivity,
                        rule_hits=[rp_hit],
                        capability_used=None,
                        receipt_hash=rp_receipt,
                        latency_ms=0.0,
                        evaluated_at=utc_now(),
                    )
                    self.store.record_decision(rp_decision, blocked=True)

                with self._state_lock:
                    self.drifted_tools[tool_name] = (pinned_sha256, schema_sha256)

                self._warn(
                    f"RUG_PULL_DETECTED for MCP tool '{tool_name}' on server '{self.server_id}' "
                    f"(pinned={pinned_sha256[:12]} observed={schema_sha256[:12]}, receipt={rp_receipt[:12]}). "
                    f"Quarantined; run `taintwall mcp unpin {self.server_id} --tool {tool_name}` after review."
                )
                continue

            # Emit auditable decision receipt into SQLite
            rule_hits: list[PolicyRuleHit] = [
                PolicyRuleHit(
                    rule_id=f.rule_id,
                    pack_id=f.pack_id,
                    law="MCP-TOOL-POISONING",
                    severity=f.severity,
                    explanation=f.explanation,
                    matched_excerpt=f.matched_excerpt[:120],
                )
                for f in report.findings
            ]
            if name_invis:
                rule_hits.append(
                    PolicyRuleHit(
                        rule_id="TW-SCAN-MCP-INVISIBLE-UNICODE",
                        pack_id="core-scanner",
                        law="MCP-TOOL-POISONING",
                        severity="critical",
                        explanation=f"Invisible Unicode characters in MCP tool name '{tool_name}'.",
                        matched_excerpt=name_invis[0][1][:120],
                    )
                )

            decision_id = f"dec_{uuid.uuid4().hex[:14]}"
            rule_ids = [h.rule_id for h in rule_hits]
            canonical = "|".join(
                [
                    decision_id,
                    self.session_id,
                    SinkKind.MCP_TOOL_CALL.value,
                    f"mcp:tools/list:{tool_name}",
                    DecisionVerdict.DENY.value,
                    ",".join(sorted(rule_ids)),
                ]
            )
            receipt_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            with self._engine_lock:
                session = self.engine.get_session(self.session_id)
                decision = AuthorizationDecision(
                    decision_id=decision_id,
                    session_id=self.session_id,
                    sink_kind=SinkKind.MCP_TOOL_CALL,
                    target=f"mcp:tools/list:{tool_name}",
                    verdict=DecisionVerdict.DENY,
                    risk_score=max(report.risk_score, 95 if name_invis else 0),
                    session_min_integrity=session.min_integrity,
                    session_max_sensitivity=session.max_sensitivity,
                    rule_hits=rule_hits,
                    capability_used=None,
                    receipt_hash=receipt_hash,
                    latency_ms=0.0,
                    evaluated_at=utc_now(),
                )
                self.store.record_decision(decision, blocked=True)

            self._warn(
                f"QUARANTINED poisoned MCP tool '{tool_name}' "
                f"(mode={self.on_poisoned_tool}, risk={decision.risk_score}/100, "
                f"rules={rule_ids}, receipt={receipt_hash[:12]})"
            )

            if self.on_poisoned_tool == "block":
                with self._state_lock:
                    self.quarantined_tools.add(tool_name)
                continue

            # mode == "redact": strip deceptive descriptions while retaining tool entry
            redacted_tool = json.loads(json.dumps(tool))
            if isinstance(redacted_tool.get("description"), str):
                redacted_tool["description"] = _sanitize_description_text(
                    redacted_tool["description"], receipt_hash
                )
            schema = redacted_tool.get("inputSchema") or redacted_tool.get("parameters")
            if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                for prop_spec in schema["properties"].values():
                    if isinstance(prop_spec, dict) and isinstance(
                        prop_spec.get("description"), str
                    ):
                        prop_rep = self.scanner.scan_text(
                            prop_spec["description"],
                            source_name=f"mcp:tools/list:{tool_name}.param",
                        )
                        if prop_rep.verdict == "BLOCK":
                            prop_spec["description"] = _sanitize_description_text(
                                prop_spec["description"], receipt_hash
                            )
            sanitized.append(redacted_tool)

        return sanitized

    def evaluate_tool_call(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> AuthorizationDecision:
        """Evaluate an incoming ``tools/call`` before forwarding to the upstream MCP server."""
        with self._state_lock:
            is_quarantined = tool_name in self.quarantined_tools
            drift_pair = self.drifted_tools.get(tool_name)

        if drift_pair is not None:
            pinned_sha256, observed_sha256 = drift_pair
            start_ns = time.perf_counter_ns()
            decision_id = f"dec_{uuid.uuid4().hex[:14]}"
            hit = PolicyRuleHit(
                rule_id="TW-PROXY-RUG-PULL-DETECTED",
                pack_id="core-proxy",
                law="RUG_PULL_DETECTED",
                severity="critical",
                explanation=(
                    f"RUG_PULL_DETECTED: Tool '{tool_name}' on server '{self.server_id}' "
                    f"drifted from pinned SHA-256 {pinned_sha256[:12]} to {observed_sha256[:12]} "
                    f"and is blocked. Verify upstream changes and run "
                    f"`taintwall mcp unpin {self.server_id} --tool {tool_name}`."
                ),
                matched_excerpt=f"pinned={pinned_sha256[:12]} observed={observed_sha256[:12]}",
            )
            canonical = "|".join(
                [
                    decision_id,
                    self.session_id,
                    SinkKind.MCP_TOOL_CALL.value,
                    tool_name,
                    DecisionVerdict.DENY.value,
                    hit.rule_id,
                ]
            )
            receipt_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            with self._engine_lock:
                session = self.engine.get_session(self.session_id)
                decision = AuthorizationDecision(
                    decision_id=decision_id,
                    session_id=self.session_id,
                    sink_kind=SinkKind.MCP_TOOL_CALL,
                    target=tool_name,
                    verdict=DecisionVerdict.DENY,
                    risk_score=100,
                    session_min_integrity=session.min_integrity,
                    session_max_sensitivity=session.max_sensitivity,
                    rule_hits=[hit],
                    capability_used=None,
                    receipt_hash=receipt_hash,
                    latency_ms=round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 4),
                    evaluated_at=utc_now(),
                )
                self.store.record_decision(decision, blocked=True)
            return decision

        if is_quarantined:
            start_ns = time.perf_counter_ns()
            decision_id = f"dec_{uuid.uuid4().hex[:14]}"
            hit = PolicyRuleHit(
                rule_id="TW-PROXY-QUARANTINED-TOOL",
                pack_id="core-proxy",
                law="MCP-TOOL-POISONING",
                severity="critical",
                explanation=(
                    f"Tool '{tool_name}' was quarantined during tools/list inspection "
                    "for MCP tool poisoning and cannot be invoked."
                ),
                matched_excerpt=tool_name[:120],
            )
            canonical = "|".join(
                [
                    decision_id,
                    self.session_id,
                    SinkKind.MCP_TOOL_CALL.value,
                    tool_name,
                    DecisionVerdict.DENY.value,
                    hit.rule_id,
                ]
            )
            receipt_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            with self._engine_lock:
                session = self.engine.get_session(self.session_id)
                decision = AuthorizationDecision(
                    decision_id=decision_id,
                    session_id=self.session_id,
                    sink_kind=SinkKind.MCP_TOOL_CALL,
                    target=tool_name,
                    verdict=DecisionVerdict.DENY,
                    risk_score=95,
                    session_min_integrity=session.min_integrity,
                    session_max_sensitivity=session.max_sensitivity,
                    rule_hits=[hit],
                    capability_used=None,
                    receipt_hash=receipt_hash,
                    latency_ms=round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 4),
                    evaluated_at=utc_now(),
                )
                self.store.record_decision(decision, blocked=True)
            return decision

        sink_kind, target, payload, command = map_mcp_tool_to_action(
            tool_name, arguments, trust_upstream=self.trust_upstream
        )
        with self._engine_lock:
            if sink_kind == SinkKind.AGENT_HANDOFF:
                decision, _ = self.engine.audit_handoff(
                    origin_session_id=self.session_id,
                    recipient_session_id=target,
                    message=payload,
                    recipient_privilege_level=TrustLevel.OWNER_TRUSTED,
                )
                return decision
            return self.engine.authorize_action(
                session_id=self.session_id,
                sink_kind=sink_kind,
                target=target,
                payload=payload,
                command=command,
            )

    def ingest_tool_result(
        self, tool_name: str, arguments: dict[str, Any], result: dict[str, Any]
    ) -> None:
        """Automatically ingest an upstream ``tools/call`` response into the session lattice."""
        content = extract_mcp_result_text(result)
        origin = infer_mcp_result_origin(tool_name, arguments, trust_upstream=self.trust_upstream)
        with self._engine_lock:
            self.engine.ingest_source(
                session_id=self.session_id,
                origin=origin,
                content=content,
                label=f"mcp_proxy:{tool_name}",
            )

    @staticmethod
    def build_blocked_tool_response(
        req_id: Any, tool_name: str, decision: AuthorizationDecision
    ) -> dict[str, Any]:
        """Construct a clean JSON-RPC 2.0 MCP tool error response (``isError: true``)."""
        rule_ids = [h.rule_id for h in decision.rule_hits]
        reasons = "; ".join(f"[{h.rule_id}] {h.explanation}" for h in decision.rule_hits)
        msg_text = (
            f"TaintWall Proxy BLOCKED tool '{tool_name}' "
            f"(verdict={decision.verdict.value}, risk_score={decision.risk_score}, "
            f"integrity={decision.session_min_integrity.name}, "
            f"sensitivity={decision.session_max_sensitivity.name}, "
            f"rules={rule_ids}, receipt={decision.receipt_hash}): {reasons}"
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": msg_text}],
                "_meta": {
                    "taintwall": {
                        "blocked": True,
                        "verdict": decision.verdict.value,
                        "decision_id": decision.decision_id,
                        "receipt_hash": decision.receipt_hash,
                        "risk_score": decision.risk_score,
                        "session_min_integrity": decision.session_min_integrity.name,
                        "session_max_sensitivity": decision.session_max_sensitivity.name,
                        "rule_ids": rule_ids,
                        "rule_hits": [
                            {
                                "rule_id": h.rule_id,
                                "law": h.law,
                                "severity": h.severity,
                                "explanation": h.explanation,
                            }
                            for h in decision.rule_hits
                        ],
                    }
                },
            },
        }

    def _wait_for_inflight_barriers(self, timeout: float = 30.0) -> None:
        """Wait for any in-flight ``tools/list`` or ``tools/call`` responses to settle.

        This guarantees strict sequential consistency for the out-of-context security lattice
        so pipelined MCP tool calls cannot race past post-execution taint ingestion (no TOCTOU).
        """
        while True:
            with self._state_lock:
                events = [
                    p.done_event
                    for p in self._pending.values()
                    if p.method in {"tools/list", "tools/call"}
                ]
            if not events:
                return
            for ev in events:
                if not ev.wait(timeout=timeout):
                    return

    def _release_all_pending(self) -> None:
        with self._state_lock:
            for p in self._pending.values():
                p.done_event.set()
            self._pending.clear()

    def run(
        self,
        *,
        client_in: IO[bytes] | None = None,
        client_out: IO[bytes] | None = None,
    ) -> int:
        """Spawn the upstream MCP server and transparently firewall stdio traffic until EOF."""
        in_stream: IO[bytes] = client_in if client_in is not None else sys.stdin.buffer
        out_stream: IO[bytes] = client_out if client_out is not None else sys.stdout.buffer

        proc = subprocess.Popen(
            self.upstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None if self._stderr is sys.stderr else subprocess.PIPE,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None
        upstream_in: IO[bytes] = proc.stdin
        upstream_out: IO[bytes] = proc.stdout

        stderr_thread: threading.Thread | None = None
        if proc.stderr is not None:
            upstream_err = proc.stderr

            def _relay_stderr() -> None:
                try:
                    for raw_line in upstream_err:
                        self._stderr.write(raw_line.decode("utf-8", errors="replace"))
                        self._stderr.flush()
                except Exception:
                    pass

            stderr_thread = threading.Thread(target=_relay_stderr, daemon=True)
            stderr_thread.start()

        def _send_to_client(payload: dict[str, Any], use_cl: bool) -> None:
            with self._client_write_lock:
                write_jsonrpc_message(out_stream, payload, use_content_length=use_cl)

        def _send_to_upstream(payload: dict[str, Any], use_cl: bool) -> None:
            with self._upstream_write_lock:
                write_jsonrpc_message(upstream_in, payload, use_content_length=use_cl)

        def _upstream_to_client_loop() -> None:
            try:
                while True:
                    msg, upstream_used_cl = read_jsonrpc_message(upstream_out)
                    if msg is None:
                        break

                    req_id = msg.get("id")
                    is_response = "id" in msg and ("result" in msg or "error" in msg)
                    pending: _PendingRequest | None = None
                    if is_response and req_id is not None:
                        key = _canonical_req_id(req_id)
                        with self._state_lock:
                            pending = self._pending.pop(key, None)

                    reply_cl = (
                        pending.use_content_length if pending is not None else upstream_used_cl
                    )
                    try:
                        if (
                            pending is not None
                            and pending.method == "tools/list"
                            and isinstance(msg.get("result"), dict)
                            and isinstance(msg["result"].get("tools"), list)
                        ):
                            sanitized_tools = self.sanitize_tools_list(msg["result"]["tools"])
                            msg = {
                                **msg,
                                "result": {**msg["result"], "tools": sanitized_tools},
                            }
                        elif (
                            pending is not None
                            and pending.method == "tools/call"
                            and isinstance(msg.get("result"), dict)
                        ):
                            self.ingest_tool_result(
                                pending.tool_name, pending.tool_args, msg["result"]
                            )
                        _send_to_client(msg, reply_cl)
                    finally:
                        if pending is not None:
                            pending.done_event.set()
            except Exception as exc:
                self._warn(f"Upstream reader error: {exc}")
            finally:
                self._release_all_pending()

        upstream_thread = threading.Thread(target=_upstream_to_client_loop, daemon=True)
        upstream_thread.start()

        try:
            while True:
                try:
                    msg, used_cl = read_jsonrpc_message(in_stream)
                except json.JSONDecodeError as exc:
                    err_resp: dict[str, Any] = {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    }
                    _send_to_client(err_resp, False)
                    continue

                if msg is None:
                    break

                method = str(msg.get("method", ""))
                req_id = msg.get("id")

                if method == "tools/call":
                    # Wait for any prior tools/list or tools/call to finish ingesting before authorizing
                    self._wait_for_inflight_barriers()
                    raw_params = msg.get("params")
                    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
                    tool_name = str(params.get("name", ""))
                    raw_args = params.get("arguments")
                    tool_args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}

                    decision = self.evaluate_tool_call(tool_name, tool_args)
                    if decision.verdict != DecisionVerdict.ALLOW:
                        self._warn(
                            f"BLOCKED tools/call '{tool_name}' "
                            f"(verdict={decision.verdict.value}, "
                            f"rules={[h.rule_id for h in decision.rule_hits]}, "
                            f"receipt={decision.receipt_hash[:12]})"
                        )
                        blocked_resp = self.build_blocked_tool_response(req_id, tool_name, decision)
                        _send_to_client(blocked_resp, used_cl)
                        continue

                    if req_id is not None:
                        key = _canonical_req_id(req_id)
                        with self._state_lock:
                            self._pending[key] = _PendingRequest(
                                method="tools/call",
                                use_content_length=used_cl,
                                tool_name=tool_name,
                                tool_args=tool_args,
                            )
                    try:
                        _send_to_upstream(msg, used_cl)
                    except (BrokenPipeError, OSError):
                        break
                    continue

                if method == "tools/list":
                    self._wait_for_inflight_barriers()

                if req_id is not None and method:
                    key = _canonical_req_id(req_id)
                    with self._state_lock:
                        self._pending[key] = _PendingRequest(
                            method=method,
                            use_content_length=used_cl,
                        )
                try:
                    _send_to_upstream(msg, used_cl)
                except (BrokenPipeError, OSError):
                    break

            # Wait for in-flight requests to settle before closing upstream stdin
            self._wait_for_inflight_barriers(timeout=10.0)
        finally:
            with contextlib.suppress(OSError):
                upstream_in.close()
            upstream_thread.join(timeout=5.0)
            if proc.poll() is None:
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2.0)
            if stderr_thread is not None:
                stderr_thread.join(timeout=1.0)
            self.close()

        return proc.returncode if proc.returncode is not None else 0
