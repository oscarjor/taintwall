"""TaintWall: Deterministic Information-Flow Taint-Tracking Firewall & Skill/MCP Scanner."""

from __future__ import annotations

from taintwall.capabilities import CapabilityAuthority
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
    TaintEnvelope,
    TaintSource,
    ThreatPack,
    ThreatPattern,
    TrustLevel,
)

__version__ = "0.2.0"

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
    "TaintEnvelope",
    "TaintFirewallEngine",
    "TaintSource",
    "TaintStore",
    "ThreatPack",
    "ThreatPattern",
    "TrustLevel",
    "__version__",
]
