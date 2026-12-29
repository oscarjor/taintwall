"""Pure-stdlib JSON-RPC 2.0 MCP stdio server exposing TaintWall tools and resources."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from taintwall.packs.registry import PackRegistry
from taintwall.policy import TaintFirewallEngine
from taintwall.scanner import SkillScanner
from taintwall.storage import TaintStore
from taintwall.types import CapabilityToken, SensitivityLevel, SinkKind, TrustLevel

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "taintwall"
SERVER_VERSION = "0.3.0"

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "taintwall_ingest_source",
        "description": (
            "Ingest an external or local data source into the out-of-context security lattice, "
            "detecting prompt injections and zero-plaintext secret fingerprints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "origin": {"type": "string"},
                "content": {"type": "string"},
                "label": {"type": "string"},
                "declared_trust": {"type": "integer", "minimum": 0, "maximum": 4},
                "declared_sensitivity": {"type": "integer", "minimum": 0, "maximum": 3},
            },
            "required": ["origin", "content"],
        },
    },
    {
        "name": "taintwall_authorize_action",
        "description": (
            "Deterministically authorize an agent sink action against the 4 Non-Interference "
            "Laws, secret fingerprints, and loaded community threat packs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "sink_kind": {"type": "string", "enum": [k.value for k in SinkKind]},
                "target": {"type": "string"},
                "payload": {"type": "string"},
                "command": {"type": "string"},
                "capability_token": {"type": "object"},
            },
            "required": ["sink_kind", "target"],
        },
    },
    {
        "name": "taintwall_scan_skill",
        "description": (
            "Scan a file, directory, inline prompt, or MCP tools/list JSON schema for hidden "
            "prompt injections, invisible Unicode tags, tool shadowing, and exfil beacons."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
                "source_name": {"type": "string"},
                "packs": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    {
        "name": "taintwall_mint_capability",
        "description": (
            "Mint an HMAC-SHA256 signed, scope-bound, TTL-limited, single-use capability token "
            "for an explicitly human-approved exception."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
                "sink_kind": {"type": "string", "enum": [k.value for k in SinkKind]},
                "target_pattern": {"type": "string"},
                "ttl_seconds": {"type": "integer", "minimum": 1, "default": 300},
                "max_uses": {"type": "integer", "minimum": 1, "default": 1},
                "issued_by": {"type": "string", "default": "human-operator"},
            },
            "required": ["sink_kind", "target_pattern"],
        },
    },
    {
        "name": "taintwall_session_status",
        "description": "Inspect the current out-of-context security lattice state for a session.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string"},
            },
        },
    },
    {
        "name": "taintwall_audit_handoff",
        "description": (
            "Enforce Law 4 multi-agent taint boundaries, blocking taint laundering and "
            "secret smuggling while propagating a deterministic TaintEnvelope."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "origin_session_id": {"type": "string"},
                "recipient_session_id": {"type": "string"},
                "message": {"type": "string"},
                "recipient_privilege_level": {"type": "integer", "minimum": 0, "maximum": 4},
                "hop_count": {"type": "integer", "minimum": 1, "default": 1},
                "capability_token": {"type": "object"},
            },
            "required": ["recipient_session_id", "message"],
        },
    },
]

RESOURCE_DEFINITIONS: list[dict[str, str]] = [
    {
        "uri": "taintwall://session/state",
        "name": "Current Session Security Lattice",
        "description": "Live out-of-context Biba x Bell-LaPadula taint state for the active session.",
        "mimeType": "application/json",
    },
    {
        "uri": "taintwall://audit/summary",
        "name": "TaintWall Audit Summary",
        "description": "Aggregate decision counts, tracked sessions, and recent receipts.",
        "mimeType": "application/json",
    },
]


class TaintWallMCPServer:
    """Zero-dependency JSON-RPC 2.0 stdio MCP server backed by SQLite."""

    def __init__(
        self,
        *,
        db_path: str | Path = ".taintwall/taintwall.db",
        default_session: str = "default",
        workspace_root: str = ".",
    ) -> None:
        self.store = TaintStore(db_path)
        self.registry = PackRegistry.load_default()
        self.engine = TaintFirewallEngine(
            self.store,
            packs=self.registry.list_packs(),
            workspace_root=workspace_root,
        )
        self.default_session = default_session
        self.engine.get_session(default_session)

    def close(self) -> None:
        """Close the backing SQLite store."""
        self.store.close()

    def handle_request(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
        req_id = request.get("id")
        method = str(request.get("method", ""))
        params = request.get("params") or {}

        if method == "notifications/initialized" or (
            method.startswith("notifications/") and req_id is None
        ):
            return None

        try:
            if method == "initialize":
                result: dict[str, Any] = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                }
                return {"jsonrpc": "2.0", "id": req_id, "result": result}

            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}

            if method == "tools/list":
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFINITIONS}}

            if method == "tools/call":
                tool_name = str(params.get("name", ""))
                args = params.get("arguments") or {}
                payload = self._dispatch_tool(tool_name, args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    },
                }

            if method == "resources/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"resources": RESOURCE_DEFINITIONS},
                }

            if method == "resources/read":
                uri = str(params.get("uri", ""))
                text = self._read_resource(uri)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": [{"uri": uri, "mimeType": "application/json", "text": text}]
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "taintwall_ingest_source":
            session_id = str(args.get("session_id") or self.default_session)
            trust_raw = args.get("declared_trust")
            sens_raw = args.get("declared_sensitivity")
            state = self.engine.ingest_source(
                session_id=session_id,
                origin=str(args["origin"]),
                content=str(args["content"]),
                label=str(args["label"]) if args.get("label") is not None else None,
                declared_trust=TrustLevel(int(trust_raw)) if trust_raw is not None else None,
                declared_sensitivity=(
                    SensitivityLevel(int(sens_raw)) if sens_raw is not None else None
                ),
            )
            return json.loads(state.model_dump_json())  # type: ignore[no-any-return]

        if name == "taintwall_authorize_action":
            session_id = str(args.get("session_id") or self.default_session)
            cap_raw = args.get("capability_token")
            cap_token = CapabilityToken.model_validate(cap_raw) if cap_raw else None
            decision = self.engine.authorize_action(
                session_id=session_id,
                sink_kind=SinkKind(str(args["sink_kind"])),
                target=str(args["target"]),
                payload=str(args.get("payload", "")),
                command=str(args.get("command", "")),
                capability_token=cap_token,
            )
            return json.loads(decision.model_dump_json())  # type: ignore[no-any-return]

        if name == "taintwall_scan_skill":
            pack_ids = args.get("packs")
            selected = (
                self.registry.select(list(pack_ids)) if pack_ids else self.registry.list_packs()
            )
            scanner = SkillScanner(packs=selected)
            if args.get("path"):
                report = scanner.scan_path(str(args["path"]))
            elif args.get("content") is not None:
                report = scanner.scan_text(
                    str(args["content"]),
                    source_name=str(args.get("source_name") or "<inline>"),
                )
            else:
                raise ValueError("Either 'path' or 'content' must be provided.")
            return json.loads(report.model_dump_json())  # type: ignore[no-any-return]

        if name == "taintwall_mint_capability":
            session_id = str(args.get("session_id") or self.default_session)
            token = self.engine.authority.mint(
                session_id=session_id,
                sink_kind=SinkKind(str(args["sink_kind"])),
                target_pattern=str(args["target_pattern"]),
                ttl_seconds=int(args.get("ttl_seconds", 300)),
                max_uses=int(args.get("max_uses", 1)),
                issued_by=str(args.get("issued_by", "human-operator")),
            )
            return json.loads(token.model_dump_json())  # type: ignore[no-any-return]

        if name == "taintwall_session_status":
            session_id = str(args.get("session_id") or self.default_session)
            state = self.engine.get_session(session_id)
            return json.loads(state.model_dump_json())  # type: ignore[no-any-return]

        if name == "taintwall_audit_handoff":
            origin_sid = str(args.get("origin_session_id") or self.default_session)
            recipient_sid = str(args["recipient_session_id"])
            priv_raw = args.get("recipient_privilege_level")
            cap_raw = args.get("capability_token")
            cap_token = CapabilityToken.model_validate(cap_raw) if cap_raw else None
            decision, envelope = self.engine.audit_handoff(
                origin_session_id=origin_sid,
                recipient_session_id=recipient_sid,
                message=str(args["message"]),
                recipient_privilege_level=(
                    TrustLevel(int(priv_raw)) if priv_raw is not None else TrustLevel.OWNER_TRUSTED
                ),
                hop_count=int(args.get("hop_count", 1)),
                capability_token=cap_token,
            )
            return {
                "decision": json.loads(decision.model_dump_json()),
                "envelope": json.loads(envelope.model_dump_json()),
            }

        raise ValueError(f"Unknown tool: {name}")

    def _read_resource(self, uri: str) -> str:
        if uri == "taintwall://session/state":
            return self.engine.get_session(self.default_session).model_dump_json(indent=2)
        if uri == "taintwall://audit/summary":
            summary = self.store.audit_summary()
            recent = [json.loads(d.model_dump_json()) for d in self.store.list_decisions(limit=10)]
            return json.dumps({**summary, "recent_decisions": recent}, indent=2)
        raise ValueError(f"Unknown resource URI: {uri}")

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Serve JSON-RPC 2.0 requests over stdio until EOF."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout

        while True:
            line = in_stream.readline()
            if not line:
                break
            stripped = line.strip()
            if not stripped:
                continue

            use_content_length = False
            if stripped.lower().startswith("content-length:"):
                use_content_length = True
                length = int(stripped.split(":", 1)[1].strip())
                # Consume headers until empty line
                while True:
                    hdr = in_stream.readline()
                    if not hdr or hdr.strip() == "":
                        break
                raw_body = in_stream.read(length)
            else:
                raw_body = stripped

            try:
                req = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                self._write_response(out_stream, err_resp, use_content_length)
                continue

            resp = self.handle_request(req)
            if resp is not None:
                self._write_response(out_stream, resp, use_content_length)

    @staticmethod
    def _write_response(
        out_stream: TextIO, payload: dict[str, Any], use_content_length: bool
    ) -> None:
        body = json.dumps(payload)
        if use_content_length:
            encoded_len = len(body.encode("utf-8"))
            out_stream.write(f"Content-Length: {encoded_len}\r\n\r\n{body}")
        else:
            out_stream.write(body + "\n")
        out_stream.flush()
