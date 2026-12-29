"""TaintWall: Deterministic Information-Flow Taint-Tracking Firewall & Skill/MCP Scanner."""

from __future__ import annotations

__version__ = "0.4.0"

from taintwall.audit import (
    render_audit_markdown,
    render_audit_text,
    run_audit,
)
from taintwall.capabilities import CapabilityAuthority
from taintwall.mcp.proxy import (
    TaintWallMCPProxy,
    canonicalize_tool_schema,
    compute_tool_schema_sha256,
    derive_server_id,
)
from taintwall.packs.registry import PackRegistry
from taintwall.policy import TaintFirewallEngine
from taintwall.sarif import (
    audit_report_to_sarif,
    dumps_sarif,
    findings_to_sarif,
    scan_report_to_sarif,
)
from taintwall.scanner import SkillScanner
from taintwall.storage import TaintStore
from taintwall.types import (
    AuditFinding,
    AuditGrade,
    AuditReport,
    AuthorizationDecision,
    CapabilityToken,
    DecisionVerdict,
    DiscoveredMCPServer,
    PolicyRuleHit,
    ScanFinding,
    SecretFingerprint,
    SensitivityLevel,
    SessionTaintState,
    SinkKind,
    SkillScanReport,
    StagedFileRecord,
    TaintEnvelope,
    TaintSource,
    ThreatPack,
    ThreatPattern,
    ToolSchemaPin,
    TrustLevel,
)

__all__ = [
    "AuditFinding",
    "AuditGrade",
    "AuditReport",
    "AuthorizationDecision",
    "CapabilityAuthority",
    "CapabilityToken",
    "DecisionVerdict",
    "DiscoveredMCPServer",
    "PackRegistry",
    "PolicyRuleHit",
    "ScanFinding",
    "SecretFingerprint",
    "SensitivityLevel",
    "SessionTaintState",
    "SinkKind",
    "SkillScanReport",
    "SkillScanner",
    "StagedFileRecord",
    "TaintEnvelope",
    "TaintFirewallEngine",
    "TaintSource",
    "TaintStore",
    "TaintWallMCPProxy",
    "ThreatPack",
    "ThreatPattern",
    "ToolSchemaPin",
    "TrustLevel",
    "__version__",
    "audit_report_to_sarif",
    "canonicalize_tool_schema",
    "compute_tool_schema_sha256",
    "derive_server_id",
    "dumps_sarif",
    "findings_to_sarif",
    "render_audit_markdown",
    "render_audit_text",
    "run_audit",
    "scan_report_to_sarif",
]
