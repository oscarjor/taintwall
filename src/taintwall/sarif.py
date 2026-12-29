"""Standards-compliant SARIF 2.1.0 exporter for TaintWall scan and audit reports."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

from taintwall.types import AuditReport, Severity, SkillScanReport

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "TaintWall"
TOOL_INFORMATION_URI = "https://github.com/oscarjor/taintwall"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
}

_SEVERITY_TO_SECURITY_SCORE: dict[Severity, str] = {
    "critical": "9.5",
    "high": "7.5",
    "medium": "5.0",
    "low": "2.5",
}

_ANNOTATION_SUFFIX_RE = re.compile(r"\s+\([^()]+\)$")


class SarifFindingLike(Protocol):
    """Structural protocol satisfied by both ScanFinding and AuditFinding."""

    rule_id: str
    pack_id: str
    severity: Severity
    category: str
    file_path: str
    line_number: int
    explanation: str
    matched_excerpt: str


def severity_to_sarif_level(severity: Severity) -> str:
    """Map TaintWall severity to SARIF 2.1.0 result level."""
    return _SEVERITY_TO_SARIF_LEVEL.get(severity, "warning")


def normalize_sarif_uri(file_path: str, *, base_dir: Path | str | None = None) -> str:
    """Normalize a finding file path into a clean POSIX relative artifact URI."""
    raw = file_path.strip()
    if not raw or raw.startswith("<"):
        return raw or "inline"

    # Strip scanner location annotations such as `mcp.json (mcp.tool[x].description)` or `#unicode-tags`
    cleaned = _ANNOTATION_SUFFIX_RE.sub("", raw)
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0]

    candidate = Path(cleaned)
    base = Path(base_dir).resolve() if base_dir is not None else Path.cwd().resolve()

    if candidate.is_absolute():
        try:
            rel = candidate.resolve().relative_to(base)
            uri = rel.as_posix()
        except ValueError:
            # Outside base_dir (e.g. discovered home config like ~/.cursor/mcp.json):
            # produce a portable relative-style POSIX path without leading slash
            uri = candidate.as_posix().lstrip("/")
    else:
        try:
            rel = (base / candidate).resolve().relative_to(base)
            uri = rel.as_posix()
        except ValueError:
            uri = candidate.as_posix()

    while uri.startswith("./"):
        uri = uri[2:]
    return uri or "inline"


def _rule_name_from_id(rule_id: str) -> str:
    """Convert rule IDs like TW-SCAN-INVISIBLE-UNICODE into PascalCase rule names."""
    parts = [p for p in re.split(r"[^A-Za-z0-9]+", rule_id) if p]
    return "".join(p.capitalize() for p in parts) or "TaintWallRule"


def _get_tool_version(override: str | None = None) -> str:
    if override is not None:
        return override
    from taintwall import __version__

    return __version__


def findings_to_sarif(
    findings: Sequence[SarifFindingLike],
    *,
    base_dir: Path | str | None = None,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Convert a sequence of TaintWall findings into a valid SARIF 2.1.0 JSON dict."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        level = severity_to_sarif_level(finding.severity)
        sec_score = _SEVERITY_TO_SECURITY_SCORE.get(finding.severity, "5.0")

        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = {
                "id": finding.rule_id,
                "name": _rule_name_from_id(finding.rule_id),
                "shortDescription": {"text": f"{finding.category}: {finding.rule_id}"},
                "fullDescription": {"text": finding.explanation},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", finding.category, finding.pack_id],
                    "precision": "high",
                    "security-severity": sec_score,
                },
            }

        uri = normalize_sarif_uri(finding.file_path, base_dir=base_dir)
        start_line = max(1, int(finding.line_number))

        remediation = getattr(finding, "remediation", "")
        msg_text = finding.explanation
        if remediation:
            msg_text = f"{msg_text} Remediation: {remediation}"

        result_props: dict[str, Any] = {
            "severity": finding.severity,
            "category": finding.category,
            "packId": finding.pack_id,
        }
        if remediation:
            result_props["remediation"] = remediation

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": start_line},
                        }
                    }
                ],
                "properties": result_props,
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": _get_tool_version(tool_version),
                        "informationUri": TOOL_INFORMATION_URI,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def scan_report_to_sarif(
    report: SkillScanReport,
    *,
    base_dir: Path | str | None = None,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Export a SkillScanReport as a SARIF 2.1.0 dictionary."""
    resolved_base = base_dir
    if resolved_base is None:
        target_path = Path(report.target)
        if target_path.exists():
            resolved_base = target_path if target_path.is_dir() else target_path.parent
    return findings_to_sarif(
        report.findings,
        base_dir=resolved_base,
        tool_version=tool_version,
    )


def audit_report_to_sarif(
    report: AuditReport,
    *,
    base_dir: Path | str | None = None,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Export an AuditReport as a SARIF 2.1.0 dictionary."""
    resolved_base = base_dir if base_dir is not None else Path(report.root)
    return findings_to_sarif(
        report.findings,
        base_dir=resolved_base,
        tool_version=tool_version,
    )


def dumps_sarif(sarif_doc: dict[str, Any], *, indent: int = 2) -> str:
    """Serialize a SARIF 2.1.0 dict to formatted JSON."""
    return json.dumps(sarif_doc, indent=indent, ensure_ascii=False)
