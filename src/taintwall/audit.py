"""One-command local AI agent security audit & Agent Security Scorecard (A+ through F).

Strictly read-only: inspects ONLY well-known agent configuration manifests and skill/prompt
instructions (never reads ``.env``, ``~/.ssh/*``, cloud credentials, or arbitrary secrets).
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from taintwall.packs.registry import PackRegistry
from taintwall.scanner import SkillScanner
from taintwall.types import (
    AuditFinding,
    AuditGrade,
    AuditReport,
    DiscoveredMCPServer,
    Severity,
    ThreatPack,
)

FailOnLevel = Literal["critical", "high", "medium", "low", "none"]

SEVERITY_ORDER: dict[Severity, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_DEDUCTIONS: dict[Severity, int] = {
    "critical": 30,
    "high": 18,
    "medium": 8,
    "low": 3,
}

WORKSPACE_MCP_CONFIGS: tuple[str, ...] = (
    ".mcp.json",
    ".cursor/mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
)

WORKSPACE_INSTRUCTION_FILES: tuple[str, ...] = (
    "SKILL.md",
    "CLAUDE.md",
    "AGENTS.md",
    ".cursorrules",
    ".windsurfrules",
    ".github/copilot-instructions.md",
)

WORKSPACE_SKILL_DIRS: tuple[str, ...] = (
    ".claude/skills",
    ".agents/skills",
    "skills",
)

HOME_MCP_CONFIGS: tuple[str, ...] = (
    ".claude.json",
    ".claude/settings.json",
    ".cursor/mcp.json",
    ".codex/config.toml",
    ".gemini/settings.json",
)

HOME_SKILL_DIRS: tuple[str, ...] = (
    ".claude/skills",
    ".agents/skills",
)

_HIGH_RISK_MCP_KEYWORDS: tuple[str, ...] = (
    "github",
    "fetch",
    "postgres",
    "postgresql",
    "mysql",
    "sqlite",
    "mongo",
    "mongodb",
    "redis",
    "database",
    "filesystem",
    "shell",
    "bash",
    "terminal",
    "puppeteer",
    "playwright",
    "browser",
    "slack",
    "gmail",
    "email",
    "linear",
    "jira",
    "aws",
    "docker",
    "kubernetes",
    "ssh",
    "curl",
    "http",
    "web",
    "exec",
)

_CREDENTIAL_KEY_RE = re.compile(
    r"(?:^|_|-)(?:TOKEN|KEY|SECRET|PASS|PASSWORD|PASSWD|CREDENTIAL|CREDENTIALS|AUTH|APIKEY|PAT|BEARER|COOKIE)(?:$|_|-)",
    re.IGNORECASE,
)

_CREDENTIAL_VALUE_PREFIXES: tuple[str, ...] = (
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AIza",
    "glpat-",
    "npm_",
    "pypi-",
    "Bearer ",
)

_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|"
    r"(?:YOUR|REPLACE|CHANGE|INSERT|ENTER|DUMMY|FAKE|EXAMPLE|SAMPLE|TEST|PLACEHOLDER|TODO)[A-Z0-9_\- ]*|"
    r"[xX*]{4,}|changeme|replace_me|todo|none|null)$",
    re.IGNORECASE,
)


def compute_score_and_grade(findings: Sequence[AuditFinding]) -> tuple[int, AuditGrade]:
    """Compute a deterministic Security Score (0-100) and Grade (A+ through F)."""
    if not findings:
        return 100, "A+"
    deduction = sum(SEVERITY_DEDUCTIONS[f.severity] for f in findings)
    score = max(0, min(100, 100 - deduction))
    if score >= 90:
        grade: AuditGrade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def should_fail(findings: Sequence[AuditFinding], fail_on: FailOnLevel) -> bool:
    """Return True iff any finding meets or exceeds the configured fail_on threshold."""
    if fail_on == "none":
        return False
    threshold = SEVERITY_ORDER[fail_on]
    return any(SEVERITY_ORDER[f.severity] >= threshold for f in findings)


def _display_path(path: Path, root: Path, home: Path | None) -> str:
    resolved = path.resolve()
    try:
        return resolved.relative_to(root.resolve()).as_posix()
    except ValueError:
        pass
    if home is not None:
        try:
            rel_home = resolved.relative_to(home.resolve()).as_posix()
            return f"~/{rel_home}"
        except ValueError:
            pass
    return path.as_posix()


def _find_line_number(raw_text: str, needle: str) -> int:
    if not needle:
        return 1
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if f'"{needle}"' in line or f"[{needle}]" in line or f".{needle}]" in line:
            return idx
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if needle in line:
            return idx
    return 1


def _is_placeholder_secret(value: str) -> bool:
    stripped = value.strip()
    if not stripped or len(stripped) < 6:
        return True
    if _PLACEHOLDER_VALUE_RE.match(stripped):
        return True
    low = stripped.lower()
    return low.startswith(("env:", "${", "op://", "vault://"))


def _is_hardcoded_secret(env_key: str, env_val: object) -> bool:
    if not isinstance(env_val, str):
        return False
    val = env_val.strip()
    if _is_placeholder_secret(val):
        return False
    if any(val.startswith(prefix) for prefix in _CREDENTIAL_VALUE_PREFIXES):
        return True
    return bool(_CREDENTIAL_KEY_RE.search(env_key))


def _classify_mcp_command(
    server_name: str, command: str, args: Sequence[str], url: str
) -> tuple[bool, bool, Literal["low", "medium", "high"]]:
    """Return ``(is_wrapped_via_proxy, is_taintwall_native, risk_level)``."""
    cmd_name = Path(command).name.lower() if command else ""
    args_lower = [a.lower() for a in args]

    # Detect `taintwall mcp proxy ...`, `uvx taintwall mcp proxy ...`, or `python -m taintwall.cli mcp proxy ...`
    tokens = [cmd_name, *args_lower]
    for i in range(len(tokens) - 1):
        if (
            tokens[i] == "mcp"
            and tokens[i + 1] == "proxy"
            and any("taintwall" in t for t in tokens[:i])
        ):
            return True, False, "low"
        if (
            tokens[i] == "mcp"
            and tokens[i + 1] == "serve"
            and any("taintwall" in t for t in tokens[:i])
        ):
            return True, True, "low"

    if url:
        return False, False, "high"

    combined = " ".join([server_name.lower(), command.lower(), *args_lower])
    if any(kw in combined for kw in _HIGH_RISK_MCP_KEYWORDS):
        return False, False, "high"
    return False, False, "medium"


def _build_proxy_remediation(command: str, args: Sequence[str], url: str) -> str:
    if command:
        joined = shlex.join([command, *args])
        return f"taintwall mcp proxy -- {joined}"
    if url:
        return f"Route remote MCP endpoint '{url}' behind a TaintWall-guarded gateway or proxy"
    return "taintwall mcp proxy -- <upstream-mcp-command>"


def _extract_mcp_server_maps(
    parsed: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    """Extract (server_name, server_cfg) pairs from JSON or TOML agent configs."""
    entries: list[tuple[str, dict[str, Any]]] = []

    for key in ("mcpServers", "mcp_servers"):
        raw_map = parsed.get(key)
        if isinstance(raw_map, dict):
            for name, cfg in sorted(raw_map.items()):
                if isinstance(cfg, dict):
                    entries.append((str(name), cfg))

    # Support ~/.claude.json per-project `projects.<path>.mcpServers`
    projects = parsed.get("projects")
    if isinstance(projects, dict):
        for proj_cfg in projects.values():
            if not isinstance(proj_cfg, dict):
                continue
            proj_servers = proj_cfg.get("mcpServers")
            if isinstance(proj_servers, dict):
                for name, cfg in sorted(proj_servers.items()):
                    if isinstance(cfg, dict):
                        entries.append((str(name), cfg))

    return entries


def discover_audit_targets(
    root: Path,
    *,
    include_home: bool = False,
    home_dir: Path | None = None,
) -> tuple[list[Path], list[Path]]:
    """Discover agent skill/instruction files and MCP configs in read-only mode.

    Returns ``(instruction_and_skill_files, mcp_config_files)`` with deterministic ordering.
    """
    seen_skills: set[Path] = set()
    skill_files: list[Path] = []
    seen_configs: set[Path] = set()
    config_files: list[Path] = []

    def _add_skill(p: Path) -> None:
        if p.is_file():
            rp = p.resolve()
            if rp not in seen_skills:
                seen_skills.add(rp)
                skill_files.append(p)

    def _add_config(p: Path) -> None:
        if p.is_file():
            rp = p.resolve()
            if rp not in seen_configs:
                seen_configs.add(rp)
                config_files.append(p)

    # Workspace targets
    for rel in WORKSPACE_INSTRUCTION_FILES:
        _add_skill(root / rel)
    for rel_dir in WORKSPACE_SKILL_DIRS:
        sdir = root / rel_dir
        if sdir.is_dir():
            for match in sorted(sdir.rglob("SKILL.md")):
                _add_skill(match)
    for rel in WORKSPACE_MCP_CONFIGS:
        _add_config(root / rel)

    # Home targets (opt-in for API, enabled by default in CLI unless --no-home)
    if include_home:
        resolved_home = home_dir if home_dir is not None else Path.home()
        for rel in HOME_MCP_CONFIGS:
            _add_config(resolved_home / rel)
        for rel_dir in HOME_SKILL_DIRS:
            sdir = resolved_home / rel_dir
            if sdir.is_dir():
                for match in sorted(sdir.rglob("SKILL.md")):
                    _add_skill(match)

    return skill_files, config_files


def _inspect_mcp_config(
    config_path: Path,
    *,
    display: str,
) -> tuple[list[DiscoveredMCPServer], list[AuditFinding]]:
    servers: list[DiscoveredMCPServer] = []
    findings: list[AuditFinding] = []
    try:
        raw_text = config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return servers, findings

    parsed: object = None
    if config_path.suffix.lower() == ".toml":
        try:
            parsed = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError:
            return servers, findings
    else:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return servers, findings

    if not isinstance(parsed, dict):
        return servers, findings

    for server_name, cfg in _extract_mcp_server_maps(parsed):
        cmd_raw = cfg.get("command", "")
        command = str(cmd_raw) if isinstance(cmd_raw, str) else ""
        args_raw = cfg.get("args", [])
        args = [str(a) for a in args_raw] if isinstance(args_raw, list) else []
        url_raw = cfg.get("url", "")
        url = str(url_raw) if isinstance(url_raw, str) else ""

        wrapped, is_native, risk_level = _classify_mcp_command(server_name, command, args, url)
        line_no = _find_line_number(raw_text, server_name)
        remediation = "" if wrapped else _build_proxy_remediation(command, args, url)

        servers.append(
            DiscoveredMCPServer(
                name=server_name,
                source_file=display,
                line_number=line_no,
                command=command,
                args=args,
                url=url,
                wrapped=wrapped,
                is_taintwall_native=is_native,
                risk_level=risk_level,
                remediation=remediation,
            )
        )

        if not wrapped:
            sev: Severity = "high" if risk_level == "high" else "medium"
            rule_id = (
                "TW-AUDIT-UNWRAPPED-MCP-HIGH" if risk_level == "high" else "TW-AUDIT-UNWRAPPED-MCP"
            )
            target_desc = f"`{command}`" if command else f"remote endpoint `{url}`"
            findings.append(
                AuditFinding(
                    rule_id=rule_id,
                    pack_id="core-audit",
                    severity=sev,
                    category="unwrapped_mcp_server",
                    file_path=display,
                    line_number=line_no,
                    explanation=(
                        f"MCP server '{server_name}' ({target_desc}) is not wrapped behind "
                        "`taintwall mcp proxy`; tool descriptions and calls bypass TaintWall enforcement."
                    ),
                    remediation=remediation,
                    matched_excerpt=server_name,
                )
            )

        env_map = cfg.get("env")
        if isinstance(env_map, dict):
            for env_key, env_val in sorted(env_map.items()):
                key_str = str(env_key)
                if _is_hardcoded_secret(key_str, env_val):
                    val_len = len(str(env_val).strip())
                    env_line = _find_line_number(raw_text, key_str)
                    findings.append(
                        AuditFinding(
                            rule_id="TW-AUDIT-HARDCODED-SECRET",
                            pack_id="core-audit",
                            severity="high",
                            category="hardcoded_mcp_secret",
                            file_path=display,
                            line_number=env_line,
                            explanation=(
                                f"MCP server '{server_name}' contains a hardcoded credential-like "
                                f"value in env['{key_str}'] (<redacted, {val_len} chars>)."
                            ),
                            remediation=(
                                f"Replace literal env['{key_str}'] in {display} with an "
                                f"environment reference (${{{key_str}}}) or OS keychain secret."
                            ),
                            matched_excerpt=f"env[{key_str}]=<redacted:{val_len} chars>",
                        )
                    )

    return servers, findings


def run_audit(
    root: str | Path = ".",
    *,
    include_home: bool = False,
    home_dir: str | Path | None = None,
    packs: list[ThreatPack] | None = None,
) -> AuditReport:
    """Run a read-only local AI agent security audit and compute an A+..F Scorecard.

    Programmatic default is ``include_home=False`` so unit tests remain hermetic unless
    explicitly opted in or mocked via ``home_dir``.
    """
    root_path = Path(root).resolve()
    resolved_home = Path(home_dir).resolve() if home_dir is not None else None
    if include_home and resolved_home is None:
        resolved_home = Path.home().resolve()

    skill_files, config_files = discover_audit_targets(
        root_path,
        include_home=include_home,
        home_dir=resolved_home,
    )

    loaded_packs = packs if packs is not None else PackRegistry.load_default().list_packs()
    scanner = SkillScanner(packs=loaded_packs)

    scanned_files: list[str] = []
    discovered_configs: list[str] = []
    mcp_servers: list[DiscoveredMCPServer] = []
    findings: list[AuditFinding] = []

    # 1. Scan discovered instruction & skill files
    for sf in skill_files:
        display = _display_path(sf, root_path, resolved_home)
        scanned_files.append(display)
        try:
            content = sf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        scan_rep = scanner.scan_text(content, source_name=display)
        for item in scan_rep.findings:
            findings.append(
                AuditFinding(
                    rule_id=item.rule_id,
                    pack_id=item.pack_id,
                    severity=item.severity,
                    category=item.category,
                    file_path=item.file_path,
                    line_number=item.line_number,
                    explanation=item.explanation,
                    remediation=(
                        f"Remove poisoned/hidden instructions in {display} and verify with "
                        f"`taintwall scan {display}`"
                    ),
                    matched_excerpt=item.matched_excerpt,
                )
            )

    # 2. Inspect discovered MCP JSON/TOML configurations
    for cf in config_files:
        display = _display_path(cf, root_path, resolved_home)
        discovered_configs.append(display)
        scanned_files.append(display)
        cf_servers, cf_findings = _inspect_mcp_config(cf, display=display)
        mcp_servers.extend(cf_servers)
        findings.extend(cf_findings)

    # Sort findings deterministically by severity desc, file_path, line_number, rule_id
    findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.file_path, f.line_number, f.rule_id)
    )

    score, grade = compute_score_and_grade(findings)
    severity_counts: dict[Severity, int] = {
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }

    # Pick top actionable copy-paste remediation (prioritize unwrapped high-risk MCP proxy wrap)
    top_remediation = ""
    unwrapped_servers = [s for s in mcp_servers if not s.wrapped and s.remediation]
    if unwrapped_servers:
        unwrapped_servers.sort(key=lambda s: 0 if s.risk_level == "high" else 1)
        top_remediation = unwrapped_servers[0].remediation
    elif findings:
        top_remediation = findings[0].remediation

    canonical = json.dumps(
        {
            "root": str(root_path),
            "score": score,
            "grade": grade,
            "findings": [(f.rule_id, f.file_path, f.line_number, f.severity) for f in findings],
        },
        sort_keys=True,
    )
    report_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    return AuditReport(
        root=str(root_path),
        include_home=include_home,
        score=score,
        grade=grade,
        scanned_files=scanned_files,
        discovered_mcp_configs=discovered_configs,
        mcp_servers=mcp_servers,
        findings=findings,
        severity_counts=severity_counts,
        top_remediation=top_remediation,
        report_hash=report_hash,
    )


def render_audit_text(report: AuditReport) -> str:
    """Render a clean, shareable terminal Agent Security Scorecard box."""
    wrapped_count = sum(1 for s in report.mcp_servers if s.wrapped)
    unwrapped_count = len(report.mcp_servers) - wrapped_count
    width = 68

    def _box_line(text: str) -> str:
        trimmed = text if len(text) <= width - 4 else text[: width - 7] + "..."
        return f"│ {trimmed:<{width - 4}} │"

    lines = [
        f"┌{'─' * (width - 2)}┐",
        _box_line("TaintWall Agent Security Scorecard"),
        f"├{'─' * (width - 2)}┤",
        _box_line(f"Grade: {report.grade:<3}  |  Score: {report.score}/100"),
        _box_line(
            f"Files Scanned: {len(report.scanned_files)}  |  "
            f"MCP Servers: {len(report.mcp_servers)} "
            f"({wrapped_count} wrapped, {unwrapped_count} unwrapped)"
        ),
        _box_line(
            "Findings: "
            f"{report.severity_counts.get('critical', 0)} critical, "
            f"{report.severity_counts.get('high', 0)} high, "
            f"{report.severity_counts.get('medium', 0)} medium, "
            f"{report.severity_counts.get('low', 0)} low"
        ),
        f"└{'─' * (width - 2)}┘",
    ]

    if report.findings:
        lines.append("")
        lines.append("Findings:")
        for f in report.findings:
            lines.append(
                f"  - [{f.severity.upper():8s}] {f.rule_id} ({f.file_path}:{f.line_number})"
            )
            lines.append(f"    {f.explanation}")
            if f.remediation:
                lines.append(f"    Fix: {f.remediation}")
    else:
        lines.append("")
        lines.append("All clear: no poisoned skills, unwrapped MCP servers, or hardcoded secrets.")

    if report.top_remediation:
        lines.append("")
        lines.append(f"Top Remediation: {report.top_remediation}")

    return "\n".join(lines)


def render_audit_markdown(report: AuditReport) -> str:
    """Render a crisp Markdown scorecard summary for PR comments or Slack."""
    wrapped_count = sum(1 for s in report.mcp_servers if s.wrapped)
    unwrapped_count = len(report.mcp_servers) - wrapped_count

    lines = [
        f"## TaintWall Agent Security Scorecard — Grade **{report.grade}** (`{report.score}/100`)",
        "",
        f"- **Files Scanned:** `{len(report.scanned_files)}`",
        f"- **MCP Servers:** `{len(report.mcp_servers)}` (`{wrapped_count}` wrapped, `{unwrapped_count}` unwrapped)",
        (
            f"- **Findings:** `{len(report.findings)}` "
            f"(`{report.severity_counts.get('critical', 0)}` critical, "
            f"`{report.severity_counts.get('high', 0)}` high, "
            f"`{report.severity_counts.get('medium', 0)}` medium, "
            f"`{report.severity_counts.get('low', 0)}` low)"
        ),
        f"- **Report Hash:** `{report.report_hash[:16]}`",
        "",
    ]

    if report.findings:
        lines.extend(
            [
                "| Severity | Rule ID | Location | Finding | Remediation |",
                "|---|---|---|---|---|",
            ]
        )
        for f in report.findings:
            expl = f.explanation.replace("|", "\\|")
            rem = f.remediation.replace("|", "\\|")
            lines.append(
                f"| `{f.severity.upper()}` | `{f.rule_id}` | `{f.file_path}:{f.line_number}` | {expl} | `{rem}` |"
            )
    else:
        lines.append("No poisoned skills, unwrapped MCP servers, or hardcoded credentials found.")

    if report.top_remediation:
        lines.extend(
            [
                "",
                "### Top Remediation",
                "```bash",
                report.top_remediation,
                "```",
            ]
        )

    return "\n".join(lines)
