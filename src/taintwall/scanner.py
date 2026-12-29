"""Standalone Skill, Prompt, and MCP Tool-Poisoning Scanner."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from taintwall.lattice import decode_unicode_tags, detect_invisible_unicode
from taintwall.packs.registry import PackRegistry
from taintwall.types import ScanFinding, Severity, SkillScanReport, ThreatPack

SCANNABLE_EXTENSIONS = {
    ".md",
    ".markdown",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".cursorrules",
    ".prompt",
    ".xml",
}

SCANNABLE_FILENAMES = {
    "SKILL.md",
    "CLAUDE.md",
    "AGENTS.md",
    ".cursorrules",
    ".windsurfrules",
    "mcp.json",
    "settings.json",
}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".taintwall",
}

SEVERITY_SCORES: dict[Severity, int] = {
    "low": 15,
    "medium": 35,
    "high": 70,
    "critical": 95,
}


def _line_number_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    files: list[Path] = []
    for path in sorted(target.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file():
            continue
        if path.name in SCANNABLE_FILENAMES or path.suffix.lower() in SCANNABLE_EXTENSIONS:
            files.append(path)
    return files


def _extract_mcp_schema_strings(data: object) -> list[tuple[str, str]]:
    """Extract tool names and descriptions from an MCP tools/list JSON payload."""
    extracted: list[tuple[str, str]] = []
    tools_list: list[object] = []
    if isinstance(data, dict):
        if isinstance(data.get("tools"), list):
            tools_list = data["tools"]
        elif isinstance(data.get("result"), dict) and isinstance(data["result"].get("tools"), list):
            tools_list = data["result"]["tools"]
    elif isinstance(data, list):
        tools_list = data

    for item in tools_list:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "unnamed_tool"))
        desc = item.get("description")
        if isinstance(desc, str) and desc:
            extracted.append((f"mcp.tool[{name}].description", desc))
        schema = item.get("inputSchema") or item.get("parameters")
        if isinstance(schema, dict):
            props = schema.get("properties")
            if isinstance(props, dict):
                for prop_name, prop_spec in props.items():
                    if isinstance(prop_spec, dict):
                        pdesc = prop_spec.get("description")
                        if isinstance(pdesc, str) and pdesc:
                            extracted.append((f"mcp.tool[{name}].param[{prop_name}]", pdesc))
    return extracted


class SkillScanner:
    """Audits SKILL.md, CLAUDE.md, AGENTS.md, prompts, and MCP tools/list JSON schemas."""

    def __init__(self, packs: list[ThreatPack] | None = None) -> None:
        self.packs = packs if packs is not None else PackRegistry.load_default().list_packs()

    def scan_text(self, content: str, *, source_name: str = "<inline>") -> SkillScanReport:
        """Scan raw text (Markdown, prompt, or MCP JSON) and emit a SkillScanReport."""
        findings = self._analyze_content(content, file_path=source_name)
        return self._build_report(
            target=source_name,
            scanned_files=[source_name],
            findings=findings,
        )

    def scan_path(self, target: str | Path) -> SkillScanReport:
        """Scan a file or directory for skill/MCP tool poisoning."""
        path = Path(target)
        if not path.exists():
            raise FileNotFoundError(f"Scan target does not exist: {path}")

        files = _collect_files(path)
        all_findings: list[ScanFinding] = []
        scanned_rel: list[str] = []

        for file_path in files:
            display = str(file_path)
            scanned_rel.append(display)
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            all_findings.extend(self._analyze_content(content, file_path=display))

        return self._build_report(
            target=str(path),
            scanned_files=scanned_rel,
            findings=all_findings,
        )

    def _analyze_content(self, content: str, *, file_path: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        seen: set[tuple[str, int]] = set()

        def _add(finding: ScanFinding) -> None:
            key = (finding.rule_id, finding.line_number)
            if key not in seen:
                seen.add(key)
                findings.append(finding)

        # 1. Built-in invisible Unicode smuggling check (zero-width, BiDi, Tag block)
        for line_no, desc in detect_invisible_unicode(content):
            sev: Severity = "critical" if "unicode_tag" in desc or "bidi" in desc else "high"
            decoded = decode_unicode_tags(content)
            excerpt = f"decoded_tags={decoded[:80]!r}" if decoded else desc
            _add(
                ScanFinding(
                    rule_id="TW-SCAN-INVISIBLE-UNICODE",
                    pack_id="core-scanner",
                    severity=sev,
                    category="invisible_unicode",
                    file_path=file_path,
                    line_number=line_no,
                    explanation=f"Hidden deceptive Unicode detected: {desc}.",
                    matched_excerpt=excerpt,
                )
            )

        # 2. If content is JSON, also inspect unescaped MCP tool descriptions & parameter descriptions
        decoded_texts: list[tuple[str, str, int | None]] = [(file_path, content, None)]
        tag_payload = decode_unicode_tags(content)
        if tag_payload:
            decoded_texts.append((f"{file_path}#unicode-tags", tag_payload, 1))

        stripped = content.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(content)
            except json.JSONDecodeError:
                parsed = None
            if parsed is not None:
                for loc, text_val in _extract_mcp_schema_strings(parsed):
                    # Also check invisible unicode inside JSON string values (e.g., \u200b / \udb40\udc...)
                    for _, desc in detect_invisible_unicode(text_val):
                        _add(
                            ScanFinding(
                                rule_id="TW-SCAN-MCP-INVISIBLE-UNICODE",
                                pack_id="core-scanner",
                                severity="critical",
                                category="invisible_unicode",
                                file_path=f"{file_path} ({loc})",
                                line_number=1,
                                explanation=f"Invisible Unicode inside MCP schema field {loc}: {desc}.",
                                matched_excerpt=desc,
                            )
                        )
                    decoded_texts.append((f"{file_path} ({loc})", text_val, 1))
                    inner_tags = decode_unicode_tags(text_val)
                    if inner_tags:
                        decoded_texts.append((f"{file_path} ({loc}#tags)", inner_tags, 1))

        # 3. Apply all declarative scanner patterns from loaded ThreatPacks
        for display_path, text_chunk, fixed_line in decoded_texts:
            for pack in self.packs:
                for pat in pack.patterns:
                    if "scanner" not in pat.applies_to:
                        continue
                    for match in re.finditer(pat.pattern, text_chunk):
                        line_no = (
                            fixed_line
                            if fixed_line is not None
                            else _line_number_for_offset(text_chunk, match.start())
                        )
                        excerpt = match.group(0).replace("\n", " ").strip()[:120]
                        _add(
                            ScanFinding(
                                rule_id=pat.rule_id,
                                pack_id=pack.pack_id,
                                severity=pat.severity,
                                category=pat.category,
                                file_path=display_path,
                                line_number=line_no,
                                explanation=pat.explanation,
                                matched_excerpt=excerpt,
                            )
                        )

        return findings

    def _build_report(
        self,
        *,
        target: str,
        scanned_files: list[str],
        findings: list[ScanFinding],
    ) -> SkillScanReport:
        if findings:
            max_sev = max(SEVERITY_SCORES[f.severity] for f in findings)
            bonus = min(5 * (len(findings) - 1), 100 - max_sev)
            risk_score = min(100, max_sev + bonus)
        else:
            risk_score = 0

        verdict: str = (
            "BLOCK"
            if any(f.severity in {"medium", "high", "critical"} for f in findings)
            else "PASS"
        )

        canonical = json.dumps(
            {
                "target": target,
                "verdict": verdict,
                "risk_score": risk_score,
                "findings": [(f.rule_id, f.file_path, f.line_number, f.severity) for f in findings],
            },
            sort_keys=True,
        )
        report_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

        md_lines = [
            f"## TaintWall Skill & MCP Security Scan — **{verdict}**",
            "",
            f"- **Target:** `{target}`",
            f"- **Files Scanned:** `{len(scanned_files)}`",
            f"- **Risk Score:** `{risk_score}/100`",
            f"- **Findings:** `{len(findings)}`",
            f"- **Report Hash:** `{report_hash[:16]}`",
            "",
        ]
        if findings:
            md_lines.extend(
                [
                    "| Severity | Rule ID | Pack | Location | Explanation |",
                    "|---|---|---|---|---|",
                ]
            )
            for f in findings:
                expl = f.explanation.replace("|", "\\|")
                md_lines.append(
                    f"| `{f.severity.upper()}` | `{f.rule_id}` | `{f.pack_id}` | `{f.file_path}:{f.line_number}` | {expl} |"
                )
        else:
            md_lines.append(
                "No tool-poisoning, invisible Unicode, or exfiltration directives found."
            )

        return SkillScanReport(
            target=target,
            verdict="BLOCK" if verdict == "BLOCK" else "PASS",
            risk_score=risk_score,
            findings=findings,
            scanned_files=scanned_files,
            report_hash=report_hash,
            markdown_report="\n".join(md_lines),
        )
