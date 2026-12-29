"""TaintWall: Deterministic Information-Flow Taint-Tracking Firewall & Skill/MCP Scanner."""

from __future__ import annotations

from taintwall.capabilities import CapabilityAuthority
from taintwall.mcp.proxy import TaintWallMCPProxy
from taintwall.packs.registry import PackRegistry
from taintwall.policy import TaintFirewallEngine
from taintwall.scanner import SkillScanner
from taintwall.storage import TaintStore
from taintwall.types import (
    AuthorizationDecision,
    CapabilityToken,
    DecisionVerdict,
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
    TrustLevel,
)

__version__ = "0.3.0"

__all__ = [
    "AuthorizationDecision",
    "CapabilityAuthority",
    "CapabilityToken",
    "DecisionVerdict",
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
    "TrustLevel",
    "__version__",
]
