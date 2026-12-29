"""Core Pydantic v2 data models for TaintWall's information-flow security lattice."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Literal

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class TrustLevel(IntEnum):
    """Biba integrity levels (higher numeric value = more trusted)."""

    ADVERSARIAL_TAINTED = 0
    EXTERNAL_UNTRUSTED = 1
    REPO_INTERNAL = 2
    OWNER_TRUSTED = 3
    SYSTEM_TRUSTED = 4


class SensitivityLevel(IntEnum):
    """Bell-LaPadula confidentiality levels (higher numeric value = more secret)."""

    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    SECRET = 3


class SinkKind(StrEnum):
    """Action sinks guarded by the TaintWall policy engine."""

    HTTP_EGRESS = "HTTP_EGRESS"
    SHELL_EXEC = "SHELL_EXEC"
    FILE_READ = "FILE_READ"
    FILE_WRITE = "FILE_WRITE"
    EMAIL_SEND = "EMAIL_SEND"
    GIT_PUSH = "GIT_PUSH"
    MCP_TOOL_CALL = "MCP_TOOL_CALL"
    BROWSER_NAVIGATE = "BROWSER_NAVIGATE"
    AGENT_HANDOFF = "AGENT_HANDOFF"


class DecisionVerdict(StrEnum):
    """Deterministic enforcement verdict returned for every sink authorization."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_CAPABILITY = "REQUIRE_CAPABILITY"


Severity = Literal["low", "medium", "high", "critical"]


class SecretFingerprint(BaseModel):
    """Zero-plaintext cryptographic fingerprint of a detected secret and its encodings."""

    fingerprint_id: str
    label: str
    sha256: str
    preview_redacted: str
    encoded_hashes: list[str] = Field(default_factory=list)
    chunk_hashes: list[str] = Field(default_factory=list)


class StagedFileRecord(BaseModel):
    """A workspace file tracked as STAGED_SECRET after secret/tainted write."""

    normalized_path: str
    raw_path: str
    origin_session_id: str
    label: str = "STAGED_SECRET"
    min_integrity: TrustLevel
    max_sensitivity: SensitivityLevel
    fingerprint_ids: list[str] = Field(default_factory=list)
    staged_at: datetime = Field(default_factory=utc_now)


class TaintSource(BaseModel):
    """An information source ingested into an agent session."""

    source_id: str
    label: str
    origin: str
    trust_level: TrustLevel
    sensitivity_level: SensitivityLevel
    injection_signals: list[str] = Field(default_factory=list)
    secret_fingerprints: list[SecretFingerprint] = Field(default_factory=list)
    ingested_at: datetime = Field(default_factory=utc_now)


class SessionTaintState(BaseModel):
    """Out-of-context security lattice state persisted for an agent session."""

    session_id: str
    min_integrity: TrustLevel = TrustLevel.OWNER_TRUSTED
    max_sensitivity: SensitivityLevel = SensitivityLevel.PUBLIC
    sources: list[TaintSource] = Field(default_factory=list)
    secret_fingerprints: list[SecretFingerprint] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    workspace_root: str = "."
    blocked_actions_count: int = 0
    allowed_actions_count: int = 0
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class TaintEnvelope(BaseModel):
    """Propagated security lattice envelope for multi-agent handoffs."""

    origin_session_id: str
    hop_count: int = 1
    min_integrity: TrustLevel
    max_sensitivity: SensitivityLevel
    source_labels: list[str] = Field(default_factory=list)
    secret_fingerprints: list[SecretFingerprint] = Field(default_factory=list)
    envelope_hash: str


class CapabilityToken(BaseModel):
    """HMAC-SHA256 signed, scope-bound, TTL-limited capability token."""

    token_id: str
    session_id: str
    sink_kind: SinkKind
    target_pattern: str
    expires_at: datetime
    max_uses: int = 1
    uses_remaining: int = 1
    issued_by: str = "human-operator"
    signature_hmac: str


class PolicyRuleHit(BaseModel):
    """A deterministic policy law or threat-pack rule triggered during authorization."""

    rule_id: str
    pack_id: str
    law: str
    severity: Severity
    explanation: str
    matched_excerpt: str = ""


class AuthorizationDecision(BaseModel):
    """Auditable decision receipt for an evaluated agent sink action."""

    decision_id: str
    session_id: str
    sink_kind: SinkKind
    target: str
    verdict: DecisionVerdict
    risk_score: int = Field(ge=0, le=100)
    session_min_integrity: TrustLevel
    session_max_sensitivity: SensitivityLevel
    rule_hits: list[PolicyRuleHit] = Field(default_factory=list)
    capability_used: str | None = None
    receipt_hash: str
    latency_ms: float = Field(ge=0.0)
    evaluated_at: datetime = Field(default_factory=utc_now)


class ScanFinding(BaseModel):
    """A single security finding emitted by the Skill/MCP poisoning scanner."""

    rule_id: str
    pack_id: str
    severity: Severity
    category: str
    file_path: str
    line_number: int = Field(ge=1)
    explanation: str
    matched_excerpt: str = ""


class SkillScanReport(BaseModel):
    """Deterministic audit report for scanned skill files, prompts, or MCP schemas."""

    target: str
    verdict: Literal["PASS", "BLOCK"]
    risk_score: int = Field(ge=0, le=100)
    findings: list[ScanFinding] = Field(default_factory=list)
    scanned_files: list[str] = Field(default_factory=list)
    report_hash: str
    markdown_report: str


AuditGrade = Literal["A+", "A", "B", "C", "D", "F"]


class ToolSchemaPin(BaseModel):
    """SHA-256 schema pin recorded for an upstream MCP server tool to prevent rug-pulls."""

    server_id: str
    tool_name: str
    schema_sha256: str
    pinned_at: float
    last_seen_at: float


class AuditFinding(BaseModel):
    """A single security finding emitted by `taintwall audit`."""

    rule_id: str
    pack_id: str
    severity: Severity
    category: str
    file_path: str
    line_number: int = Field(default=1, ge=1)
    explanation: str
    remediation: str = ""
    matched_excerpt: str = ""


class DiscoveredMCPServer(BaseModel):
    """Metadata about an MCP server entry discovered in a local agent configuration."""

    name: str
    source_file: str
    line_number: int = Field(default=1, ge=1)
    command: str = ""
    args: list[str] = Field(default_factory=list)
    url: str = ""
    wrapped: bool = False
    is_taintwall_native: bool = False
    risk_level: Literal["low", "medium", "high"] = "medium"
    remediation: str = ""


class AuditReport(BaseModel):
    """Complete scorecard and findings report produced by `taintwall audit`."""

    root: str
    include_home: bool = False
    score: int = Field(ge=0, le=100)
    grade: AuditGrade
    scanned_files: list[str] = Field(default_factory=list)
    discovered_mcp_configs: list[str] = Field(default_factory=list)
    mcp_servers: list[DiscoveredMCPServer] = Field(default_factory=list)
    findings: list[AuditFinding] = Field(default_factory=list)
    severity_counts: dict[Severity, int] = Field(default_factory=dict)
    top_remediation: str = ""
    report_hash: str
    generated_at: datetime = Field(default_factory=utc_now)


PatternScope = Literal["scanner", "policy", "handoff"]


def _default_scanner_scope() -> list[PatternScope]:
    return ["scanner"]


class ThreatPattern(BaseModel):
    """A declarative rule inside a community policy/threat pack."""

    rule_id: str
    name: str
    category: str
    severity: Severity
    applies_to: list[PatternScope] = Field(default_factory=_default_scanner_scope)
    sink_kinds: list[SinkKind] = Field(default_factory=list)
    requires_taint: bool = False
    requires_secret: bool = False
    pattern: str
    explanation: str


class ThreatPack(BaseModel):
    """Declarative JSON threat/policy pack loaded by PackRegistry."""

    pack_id: str
    name: str
    version: str
    description: str
    author: str = "TaintWall Community"
    tags: list[str] = Field(default_factory=list)
    patterns: list[ThreatPattern] = Field(default_factory=list)
