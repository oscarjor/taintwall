"""SQLite out-of-context persistence store for TaintWall sessions, tokens, and audit logs."""

from __future__ import annotations

import json
import sqlite3
import time
from datetime import datetime
from pathlib import Path

from taintwall.types import (
    AuthorizationDecision,
    CapabilityToken,
    SecretFingerprint,
    SensitivityLevel,
    SessionTaintState,
    StagedFileRecord,
    TaintEnvelope,
    TaintSource,
    ToolSchemaPin,
    TrustLevel,
    utc_now,
)


class TaintStore:
    """Out-of-context SQLite store persisted outside the LLM's context window."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._init_schema()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    min_integrity INTEGER NOT NULL,
                    max_sensitivity INTEGER NOT NULL,
                    allowed_domains_json TEXT NOT NULL,
                    workspace_root TEXT NOT NULL,
                    blocked_actions_count INTEGER NOT NULL DEFAULT 0,
                    allowed_actions_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS taint_sources (
                    source_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    trust_level INTEGER NOT NULL,
                    sensitivity_level INTEGER NOT NULL,
                    injection_signals_json TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS secret_fingerprints (
                    fingerprint_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    source_id TEXT,
                    label TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    preview_redacted TEXT NOT NULL,
                    encoded_hashes_json TEXT NOT NULL,
                    chunk_hashes_json TEXT NOT NULL DEFAULT '[]',
                    FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS staged_files (
                    normalized_path TEXT PRIMARY KEY,
                    raw_path TEXT NOT NULL,
                    origin_session_id TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT 'STAGED_SECRET',
                    min_integrity INTEGER NOT NULL,
                    max_sensitivity INTEGER NOT NULL,
                    fingerprint_ids_json TEXT NOT NULL DEFAULT '[]',
                    staged_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS capability_tokens (
                    token_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    sink_kind TEXT NOT NULL,
                    target_pattern TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    max_uses INTEGER NOT NULL,
                    uses_remaining INTEGER NOT NULL,
                    issued_by TEXT NOT NULL,
                    signature_hmac TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_decisions (
                    decision_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    sink_kind TEXT NOT NULL,
                    target TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    decision_json TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    evaluated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS handoff_lineage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    origin_session_id TEXT NOT NULL,
                    recipient_session_id TEXT NOT NULL,
                    hop_count INTEGER NOT NULL,
                    min_integrity INTEGER NOT NULL,
                    max_sensitivity INTEGER NOT NULL,
                    envelope_json TEXT NOT NULL,
                    envelope_hash TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tool_schema_pins (
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    schema_sha256 TEXT NOT NULL,
                    pinned_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    PRIMARY KEY (server_id, tool_name)
                );
                """
            )
            # Backward-compatible migration for v0.1/v0.2 databases missing chunk_hashes_json
            cols = {
                str(r["name"])
                for r in self._conn.execute("PRAGMA table_info(secret_fingerprints)").fetchall()
            }
            if "chunk_hashes_json" not in cols:
                self._conn.execute(
                    "ALTER TABLE secret_fingerprints ADD COLUMN chunk_hashes_json TEXT NOT NULL DEFAULT '[]'"
                )

    def get_or_create_session(
        self,
        session_id: str,
        *,
        workspace_root: str = ".",
        allowed_domains: list[str] | None = None,
    ) -> SessionTaintState:
        """Fetch an existing session or initialize a clean OWNER_TRUSTED/PUBLIC session."""
        existing = self.get_session(session_id)
        if existing is not None:
            return existing
        now = utc_now()
        domains = list(allowed_domains or [])
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO sessions (
                    session_id, min_integrity, max_sensitivity, allowed_domains_json,
                    workspace_root, blocked_actions_count, allowed_actions_count,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?)
                """,
                (
                    session_id,
                    int(TrustLevel.OWNER_TRUSTED),
                    int(SensitivityLevel.PUBLIC),
                    json.dumps(domains),
                    workspace_root,
                    now.isoformat(),
                    now.isoformat(),
                ),
            )
        return SessionTaintState(
            session_id=session_id,
            min_integrity=TrustLevel.OWNER_TRUSTED,
            max_sensitivity=SensitivityLevel.PUBLIC,
            allowed_domains=domains,
            workspace_root=workspace_root,
            created_at=now,
            updated_at=now,
        )

    def get_session(self, session_id: str) -> SessionTaintState | None:
        """Load complete SessionTaintState (including sources and secret hashes) from SQLite."""
        row = self._conn.execute(
            "SELECT * FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        if row is None:
            return None

        fp_rows = self._conn.execute(
            "SELECT * FROM secret_fingerprints WHERE session_id = ?", (session_id,)
        ).fetchall()
        fps_by_source: dict[str | None, list[SecretFingerprint]] = {}
        all_fps: list[SecretFingerprint] = []
        seen_hashes: set[str] = set()
        for fp_row in fp_rows:
            fp = SecretFingerprint(
                fingerprint_id=str(fp_row["fingerprint_id"]),
                label=str(fp_row["label"]),
                sha256=str(fp_row["sha256"]),
                preview_redacted=str(fp_row["preview_redacted"]),
                encoded_hashes=json.loads(str(fp_row["encoded_hashes_json"])),
                chunk_hashes=json.loads(str(fp_row["chunk_hashes_json"])),
            )
            src_key = str(fp_row["source_id"]) if fp_row["source_id"] is not None else None
            fps_by_source.setdefault(src_key, []).append(fp)
            if fp.sha256 not in seen_hashes:
                seen_hashes.add(fp.sha256)
                all_fps.append(fp)

        source_rows = self._conn.execute(
            "SELECT * FROM taint_sources WHERE session_id = ? ORDER BY ingested_at ASC",
            (session_id,),
        ).fetchall()
        sources: list[TaintSource] = []
        for srow in source_rows:
            sid = str(srow["source_id"])
            sources.append(
                TaintSource(
                    source_id=sid,
                    label=str(srow["label"]),
                    origin=str(srow["origin"]),
                    trust_level=TrustLevel(int(srow["trust_level"])),
                    sensitivity_level=SensitivityLevel(int(srow["sensitivity_level"])),
                    injection_signals=json.loads(str(srow["injection_signals_json"])),
                    secret_fingerprints=fps_by_source.get(sid, []),
                    ingested_at=datetime.fromisoformat(str(srow["ingested_at"])),
                )
            )

        return SessionTaintState(
            session_id=str(row["session_id"]),
            min_integrity=TrustLevel(int(row["min_integrity"])),
            max_sensitivity=SensitivityLevel(int(row["max_sensitivity"])),
            sources=sources,
            secret_fingerprints=all_fps,
            allowed_domains=json.loads(str(row["allowed_domains_json"])),
            workspace_root=str(row["workspace_root"]),
            blocked_actions_count=int(row["blocked_actions_count"]),
            allowed_actions_count=int(row["allowed_actions_count"]),
            created_at=datetime.fromisoformat(str(row["created_at"])),
            updated_at=datetime.fromisoformat(str(row["updated_at"])),
        )

    def add_taint_source(
        self,
        session_id: str,
        source: TaintSource,
        new_min_integrity: TrustLevel,
        new_max_sensitivity: SensitivityLevel,
    ) -> SessionTaintState:
        """Persist a new taint source, its hashed secret fingerprints, and updated lattice bounds."""
        now = utc_now()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO taint_sources (
                    source_id, session_id, label, origin, trust_level,
                    sensitivity_level, injection_signals_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source.source_id,
                    session_id,
                    source.label,
                    source.origin,
                    int(source.trust_level),
                    int(source.sensitivity_level),
                    json.dumps(source.injection_signals),
                    source.ingested_at.isoformat(),
                ),
            )
            for fp in source.secret_fingerprints:
                self._conn.execute(
                    """
                    INSERT OR IGNORE INTO secret_fingerprints (
                        fingerprint_id, session_id, source_id, label,
                        sha256, preview_redacted, encoded_hashes_json, chunk_hashes_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        fp.fingerprint_id,
                        session_id,
                        source.source_id,
                        fp.label,
                        fp.sha256,
                        fp.preview_redacted,
                        json.dumps(fp.encoded_hashes),
                        json.dumps(fp.chunk_hashes),
                    ),
                )
            self._conn.execute(
                """
                UPDATE sessions
                SET min_integrity = MIN(min_integrity, ?),
                    max_sensitivity = MAX(max_sensitivity, ?),
                    updated_at = ?
                WHERE session_id = ?
                """,
                (int(new_min_integrity), int(new_max_sensitivity), now.isoformat(), session_id),
            )
        state = self.get_session(session_id)
        assert state is not None
        return state

    def record_decision(self, decision: AuthorizationDecision, blocked: bool) -> None:
        """Persist an auditable AuthorizationDecision and update session counters."""
        now = utc_now()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO audit_decisions (
                    decision_id, session_id, sink_kind, target, verdict,
                    risk_score, decision_json, receipt_hash, evaluated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision.decision_id,
                    decision.session_id,
                    decision.sink_kind.value,
                    decision.target,
                    decision.verdict.value,
                    decision.risk_score,
                    decision.model_dump_json(),
                    decision.receipt_hash,
                    decision.evaluated_at.isoformat(),
                ),
            )
            col = "blocked_actions_count" if blocked else "allowed_actions_count"
            self._conn.execute(
                f"UPDATE sessions SET {col} = {col} + 1, updated_at = ? WHERE session_id = ?",
                (now.isoformat(), decision.session_id),
            )

    def save_capability_token(self, token: CapabilityToken) -> None:
        """Persist a newly minted capability token."""
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO capability_tokens (
                    token_id, session_id, sink_kind, target_pattern,
                    expires_at, max_uses, uses_remaining, issued_by, signature_hmac
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token.token_id,
                    token.session_id,
                    token.sink_kind.value,
                    token.target_pattern,
                    token.expires_at.isoformat(),
                    token.max_uses,
                    token.uses_remaining,
                    token.issued_by,
                    token.signature_hmac,
                ),
            )

    def consume_capability_token(self, token_id: str) -> bool:
        """Atomically decrement uses_remaining if > 0. Returns True iff consumption succeeded."""
        with self._conn:
            cursor = self._conn.execute(
                """
                UPDATE capability_tokens
                SET uses_remaining = uses_remaining - 1
                WHERE token_id = ? AND uses_remaining > 0
                """,
                (token_id,),
            )
            return cursor.rowcount == 1

    def get_capability_token(self, token_id: str) -> CapabilityToken | None:
        """Retrieve a capability token record by ID."""
        row = self._conn.execute(
            "SELECT * FROM capability_tokens WHERE token_id = ?", (token_id,)
        ).fetchone()
        if row is None:
            return None
        return CapabilityToken(
            token_id=str(row["token_id"]),
            session_id=str(row["session_id"]),
            sink_kind=row["sink_kind"],
            target_pattern=str(row["target_pattern"]),
            expires_at=datetime.fromisoformat(str(row["expires_at"])),
            max_uses=int(row["max_uses"]),
            uses_remaining=int(row["uses_remaining"]),
            issued_by=str(row["issued_by"]),
            signature_hmac=str(row["signature_hmac"]),
        )

    def record_handoff(self, recipient_session_id: str, envelope: TaintEnvelope) -> None:
        """Persist multi-agent handoff lineage."""
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO handoff_lineage (
                    origin_session_id, recipient_session_id, hop_count,
                    min_integrity, max_sensitivity, envelope_json, envelope_hash, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.origin_session_id,
                    recipient_session_id,
                    envelope.hop_count,
                    int(envelope.min_integrity),
                    int(envelope.max_sensitivity),
                    envelope.model_dump_json(),
                    envelope.envelope_hash,
                    utc_now().isoformat(),
                ),
            )

    def list_decisions(
        self, session_id: str | None = None, limit: int = 50
    ) -> list[AuthorizationDecision]:
        """List recent AuthorizationDecisions, optionally filtered by session_id."""
        if session_id is not None:
            rows = self._conn.execute(
                """
                SELECT decision_json FROM audit_decisions
                WHERE session_id = ?
                ORDER BY evaluated_at DESC
                LIMIT ?
                """,
                (session_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT decision_json FROM audit_decisions
                ORDER BY evaluated_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [AuthorizationDecision.model_validate_json(str(r["decision_json"])) for r in rows]

    def record_staged_file(self, record: StagedFileRecord) -> None:
        """Persist or tighten a workspace file tracked as STAGED_SECRET."""
        existing = self.get_staged_file(record.normalized_path)
        if existing is not None:
            merged_integrity = TrustLevel(
                min(int(existing.min_integrity), int(record.min_integrity))
            )
            merged_sensitivity = SensitivityLevel(
                max(int(existing.max_sensitivity), int(record.max_sensitivity))
            )
            merged_fps = sorted(set(existing.fingerprint_ids) | set(record.fingerprint_ids))
        else:
            merged_integrity = record.min_integrity
            merged_sensitivity = record.max_sensitivity
            merged_fps = list(record.fingerprint_ids)

        with self._conn:
            self._conn.execute(
                """
                INSERT INTO staged_files (
                    normalized_path, raw_path, origin_session_id, label,
                    min_integrity, max_sensitivity, fingerprint_ids_json, staged_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(normalized_path) DO UPDATE SET
                    raw_path = excluded.raw_path,
                    min_integrity = excluded.min_integrity,
                    max_sensitivity = excluded.max_sensitivity,
                    fingerprint_ids_json = excluded.fingerprint_ids_json,
                    staged_at = excluded.staged_at
                """,
                (
                    record.normalized_path,
                    record.raw_path,
                    record.origin_session_id,
                    record.label,
                    int(merged_integrity),
                    int(merged_sensitivity),
                    json.dumps(merged_fps),
                    record.staged_at.isoformat(),
                ),
            )

    def get_staged_file(self, normalized_path: str) -> StagedFileRecord | None:
        """Retrieve a tracked STAGED_SECRET file record by canonical path."""
        row = self._conn.execute(
            "SELECT * FROM staged_files WHERE normalized_path = ?", (normalized_path,)
        ).fetchone()
        if row is None:
            return None
        return StagedFileRecord(
            normalized_path=str(row["normalized_path"]),
            raw_path=str(row["raw_path"]),
            origin_session_id=str(row["origin_session_id"]),
            label=str(row["label"]),
            min_integrity=TrustLevel(int(row["min_integrity"])),
            max_sensitivity=SensitivityLevel(int(row["max_sensitivity"])),
            fingerprint_ids=json.loads(str(row["fingerprint_ids_json"])),
            staged_at=datetime.fromisoformat(str(row["staged_at"])),
        )

    def list_staged_files(self) -> list[StagedFileRecord]:
        """List all tracked STAGED_SECRET files."""
        rows = self._conn.execute("SELECT * FROM staged_files ORDER BY staged_at DESC").fetchall()
        return [
            StagedFileRecord(
                normalized_path=str(row["normalized_path"]),
                raw_path=str(row["raw_path"]),
                origin_session_id=str(row["origin_session_id"]),
                label=str(row["label"]),
                min_integrity=TrustLevel(int(row["min_integrity"])),
                max_sensitivity=SensitivityLevel(int(row["max_sensitivity"])),
                fingerprint_ids=json.loads(str(row["fingerprint_ids_json"])),
                staged_at=datetime.fromisoformat(str(row["staged_at"])),
            )
            for row in rows
        ]

    def get_fingerprints_by_ids(self, fingerprint_ids: list[str]) -> list[SecretFingerprint]:
        """Fetch stored zero-plaintext SecretFingerprints by IDs (for staged-file propagation)."""
        if not fingerprint_ids:
            return []
        placeholders = ",".join("?" for _ in fingerprint_ids)
        rows = self._conn.execute(
            f"SELECT * FROM secret_fingerprints WHERE fingerprint_id IN ({placeholders})",
            tuple(fingerprint_ids),
        ).fetchall()
        return [
            SecretFingerprint(
                fingerprint_id=str(r["fingerprint_id"]),
                label=str(r["label"]),
                sha256=str(r["sha256"]),
                preview_redacted=str(r["preview_redacted"]),
                encoded_hashes=json.loads(str(r["encoded_hashes_json"])),
                chunk_hashes=json.loads(str(r["chunk_hashes_json"])),
            )
            for r in rows
        ]

    def pin_tool_schema(
        self,
        server_id: str,
        tool_name: str,
        schema_sha256: str,
        *,
        now: float | None = None,
    ) -> ToolSchemaPin:
        """Persist or refresh a SHA-256 schema pin for an upstream MCP server tool."""
        ts = time.time() if now is None else float(now)
        existing = self.get_tool_schema_pin(server_id, tool_name)
        pinned_at = (
            existing.pinned_at
            if existing is not None and existing.schema_sha256 == schema_sha256
            else ts
        )
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO tool_schema_pins (
                    server_id, tool_name, schema_sha256, pinned_at, last_seen_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(server_id, tool_name) DO UPDATE SET
                    schema_sha256 = excluded.schema_sha256,
                    pinned_at = excluded.pinned_at,
                    last_seen_at = excluded.last_seen_at
                """,
                (server_id, tool_name, schema_sha256, pinned_at, ts),
            )
        return ToolSchemaPin(
            server_id=server_id,
            tool_name=tool_name,
            schema_sha256=schema_sha256,
            pinned_at=pinned_at,
            last_seen_at=ts,
        )

    def get_tool_schema_pin(self, server_id: str, tool_name: str) -> ToolSchemaPin | None:
        """Fetch the pinned SHA-256 schema for a specific MCP server tool, if any."""
        row = self._conn.execute(
            """
            SELECT server_id, tool_name, schema_sha256, pinned_at, last_seen_at
            FROM tool_schema_pins
            WHERE server_id = ? AND tool_name = ?
            """,
            (server_id, tool_name),
        ).fetchone()
        if row is None:
            return None
        return ToolSchemaPin(
            server_id=str(row["server_id"]),
            tool_name=str(row["tool_name"]),
            schema_sha256=str(row["schema_sha256"]),
            pinned_at=float(row["pinned_at"]),
            last_seen_at=float(row["last_seen_at"]),
        )

    def list_tool_schema_pins(self, server_id: str | None = None) -> list[ToolSchemaPin]:
        """List pinned MCP tool schemas, optionally filtered by server_id."""
        if server_id is not None:
            rows = self._conn.execute(
                """
                SELECT server_id, tool_name, schema_sha256, pinned_at, last_seen_at
                FROM tool_schema_pins
                WHERE server_id = ?
                ORDER BY server_id ASC, tool_name ASC
                """,
                (server_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT server_id, tool_name, schema_sha256, pinned_at, last_seen_at
                FROM tool_schema_pins
                ORDER BY server_id ASC, tool_name ASC
                """
            ).fetchall()
        return [
            ToolSchemaPin(
                server_id=str(r["server_id"]),
                tool_name=str(r["tool_name"]),
                schema_sha256=str(r["schema_sha256"]),
                pinned_at=float(r["pinned_at"]),
                last_seen_at=float(r["last_seen_at"]),
            )
            for r in rows
        ]

    def unpin_tool_schema(self, server_id: str, tool_name: str | None = None) -> int:
        """Delete pinned tool schema(s) for a server (or one tool) and return rows removed."""
        with self._conn:
            if tool_name is not None:
                cursor = self._conn.execute(
                    "DELETE FROM tool_schema_pins WHERE server_id = ? AND tool_name = ?",
                    (server_id, tool_name),
                )
            else:
                cursor = self._conn.execute(
                    "DELETE FROM tool_schema_pins WHERE server_id = ?",
                    (server_id,),
                )
            return int(cursor.rowcount)

    def audit_summary(self) -> dict[str, object]:
        """Return an aggregate summary across all persisted sessions and decisions."""
        sess_count = int(self._conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0])
        dec_rows = self._conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM audit_decisions GROUP BY verdict"
        ).fetchall()
        verdict_counts = {str(r["verdict"]): int(r["cnt"]) for r in dec_rows}
        handoff_count = int(
            self._conn.execute("SELECT COUNT(*) FROM handoff_lineage").fetchone()[0]
        )
        staged_count = int(self._conn.execute("SELECT COUNT(*) FROM staged_files").fetchone()[0])
        pins_count = int(self._conn.execute("SELECT COUNT(*) FROM tool_schema_pins").fetchone()[0])
        return {
            "sessions_tracked": sess_count,
            "decisions_by_verdict": verdict_counts,
            "handoffs_recorded": handoff_count,
            "staged_secret_files": staged_count,
            "pinned_tool_schemas": pins_count,
        }
