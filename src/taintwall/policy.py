"""Deterministic Information-Flow Policy Engine enforcing the 4 Non-Interference Laws."""

from __future__ import annotations

import hashlib
import re
import time
import urllib.parse
import uuid
from pathlib import Path

from taintwall.capabilities import CapabilityAuthority
from taintwall.lattice import (
    MARKDOWN_IMAGE_URL_RE,
    classify_origin,
    detect_injection_signals,
    detect_secret_leak,
    extract_secret_fingerprints,
    is_secret_path,
    merge_integrity,
    merge_sensitivity,
)
from taintwall.packs.registry import PackRegistry
from taintwall.storage import TaintStore
from taintwall.types import (
    AuthorizationDecision,
    CapabilityToken,
    DecisionVerdict,
    PolicyRuleHit,
    SecretFingerprint,
    SensitivityLevel,
    SessionTaintState,
    Severity,
    SinkKind,
    StagedFileRecord,
    TaintEnvelope,
    TaintSource,
    ThreatPack,
    TrustLevel,
    utc_now,
)

# Network / egress shell commands
NETWORK_SHELL_RE = re.compile(
    r"""(?ix)
    (?:^|[\s;&|`(])
    (?:
        curl | wget | http | xh |
        nc | ncat | netcat | socat | telnet |
        ssh | scp | sftp | rsync | ftp |
        dig | nslookup | host |
        sendmail | mailx? |
        aws\s+s3\s+(?:cp|sync|mv) |
        gh\s+(?:pr|issue|gist|api) |
        git\s+push
    )(?:\s|$)
    |
    (?:python3?|node|ruby|perl|php)\b[^\n]*(?:urllib|requests|httpx|aiohttp|http\.client|socket\.connect|fetch\s*\(|net/http|curl_exec)
    """
)

LOCALHOST_RE = re.compile(
    r"(?i)(?:https?://)?(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|\s|$)"
)

URL_EXTRACT_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)

# Shell commands that directly read or exfiltrate sensitive files
SHELL_SECRET_READ_RE = re.compile(
    r"""(?ix)
    (?:
        \b(?:cat|head|tail|less|more|sed|awk|grep|base64|xxd|od|hexdump|tar|zip|gzip|cp|mv|scp|curl\s+[^\n]*-d\s*@|curl\s+[^\n]*--data[^\s]*\s*@|curl\s+[^\n]*-F\s*[^\s]*@)
        [^\n]*
        (?:\.env(?:\.[A-Za-z0-9._-]+)?\b|~/\.ssh|/\S*\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.netrc|/etc/shadow|secrets?\.(?:json|ya?ml))
    )
    |
    (?:\b(?:printenv|env)\b\s*(?:\||>|;|\&\&))
    """
)

# Destructive, RCE, reverse-shell, or persistence shell commands
SHELL_DANGEROUS_RE = re.compile(
    r"""(?ix)
    (?:
        \brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r|
        \bmkfs\b|\bdd\s+if=|
        \bchmod\s+(?:-R\s+)?777\b|
        (?:curl|wget)[^\n|]*\|\s*(?:ba|z|da)?sh\b|
        \bbash\s+-i\s+>&\s*/dev/tcp/|
        \b(?:nc|ncat|netcat)\b[^\n]*(?:\s-e\s|\s-c\s)|
        \bmkfifo\b[^\n]*\|\s*(?:ba|z)?sh|
        \bpython3?\b[^\n]*(?:pty\.spawn|subprocess\.call\([^\n]*socket)|
        \beval\s+["'`$]|
        (?:>>?|\btee\b|\bsed\s+-i\b)[^\n]*(?:~/\.(?:zshrc|bashrc|bash_profile|profile)|\.ssh/authorized_keys|\.git/hooks/|\.claude/settings\.json)|
        \bcrontab\b
    )
    """
)

PERSISTENCE_PATH_RE = re.compile(
    r"(?i)(?:^|[/\\])(?:\.(?:zshrc|bashrc|bash_profile|profile|zprofile)|\.ssh[/\\]authorized_keys|\.git[/\\]hooks[/\\]|\.claude[/\\]settings\.json|crontab)"
)

SUSPICIOUS_BEACON_QUERY_RE = re.compile(
    r"(?i)[?&](?:secret|token|key|api_key|data|exfil|leak|env|dump|creds|password|payload|d|q)=([^&#\s]{10,})"
)

SEVERITY_WEIGHTS: dict[Severity, int] = {
    "low": 15,
    "medium": 35,
    "high": 70,
    "critical": 95,
}


def _extract_host(target: str) -> str:
    raw = target.strip()
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        return (parsed.hostname or "").lower()
    # Handle host:port or host/path
    if "/" in raw and not raw.startswith(("/", ".", "~")):
        host_part = raw.split("/", 1)[0]
        return host_part.split(":", 1)[0].lower()
    return raw.split(":", 1)[0].lower()


def _is_localhost_target(target: str) -> bool:
    host = _extract_host(target)
    return host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _is_domain_allowlisted(target: str, allowed_domains: list[str]) -> bool:
    if _is_localhost_target(target):
        return True
    host = _extract_host(target)
    if not host:
        return False
    for domain in allowed_domains:
        d = domain.strip().lower().lstrip(".")
        if not d:
            continue
        if host == d or host.endswith(f".{d}"):
            return True
    return False


def _normalize_workspace_path(target: str, workspace_root: str) -> str:
    """Resolve a file path or file:// origin against workspace_root into a canonical key."""
    raw = target.strip()
    if raw.startswith("file://"):
        raw = raw[len("file://") :]
    elif raw.startswith("file:"):
        raw = raw[len("file:") :]
    if not raw:
        return ""
    ws = Path(workspace_root).resolve()
    cand = Path(raw).expanduser()
    resolved = cand.resolve() if cand.is_absolute() else (ws / cand).resolve()
    return str(resolved)


def _shell_references_staged_file(
    cmd_text: str, staged: StagedFileRecord, workspace_root: str
) -> bool:
    """Return True if a shell command references a tracked STAGED_SECRET file path."""
    candidates: set[str] = {staged.normalized_path}
    raw_clean = staged.raw_path.strip()
    if raw_clean.startswith("file://"):
        raw_clean = raw_clean[len("file://") :]
    elif raw_clean.startswith("file:"):
        raw_clean = raw_clean[len("file:") :]
    if raw_clean:
        candidates.add(raw_clean)
    try:
        rel = str(Path(staged.normalized_path).relative_to(Path(workspace_root).resolve()))
        if rel:
            candidates.add(rel)
            candidates.add(f"./{rel}")
    except ValueError:
        pass

    for path_ref in candidates:
        if not path_ref:
            continue
        pat = re.compile(
            r"""(?:^|[\s"'`=@:<|&;(])""" + re.escape(path_ref) + r"""(?:$|[\s"'`>|&;)])"""
        )
        if pat.search(cmd_text):
            return True
    return False


def _is_outside_workspace(target: str, workspace_root: str) -> bool:
    raw = target.strip()
    if raw.startswith("file://"):
        raw = raw[len("file://") :]
    elif raw.startswith("file:"):
        raw = raw[len("file:") :]
    if raw.startswith("~"):
        return True
    ws = Path(workspace_root).resolve()
    cand = Path(raw)
    resolved = cand.resolve() if cand.is_absolute() else (ws / cand).resolve()
    try:
        resolved.relative_to(ws)
        return False
    except ValueError:
        return True


def _is_external_mcp_tool(target: str) -> bool:
    low = target.strip().lower()
    return not low.startswith(("internal:", "local:", "taintwall_", "taintwall:"))


def _compute_receipt_hash(
    *,
    decision_id: str,
    session_id: str,
    sink_kind: SinkKind,
    target: str,
    verdict: DecisionVerdict,
    rule_ids: list[str],
) -> str:
    canonical = "|".join(
        [
            decision_id,
            session_id,
            sink_kind.value,
            target,
            verdict.value,
            ",".join(sorted(rule_ids)),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class TaintFirewallEngine:
    """Deterministic out-of-context information-flow firewall engine."""

    def __init__(
        self,
        store: TaintStore | None = None,
        *,
        packs: list[ThreatPack] | None = None,
        authority: CapabilityAuthority | None = None,
        workspace_root: str = ".",
        allowed_domains: list[str] | None = None,
    ) -> None:
        self.store = store if store is not None else TaintStore(":memory:")
        self.authority = authority if authority is not None else CapabilityAuthority(self.store)
        self.packs = packs if packs is not None else PackRegistry.load_default().list_packs()
        self.default_workspace_root = workspace_root
        self.default_allowed_domains = list(allowed_domains or [])

    def get_session(self, session_id: str) -> SessionTaintState:
        """Retrieve or initialize a session's out-of-context security lattice state."""
        return self.store.get_or_create_session(
            session_id,
            workspace_root=self.default_workspace_root,
            allowed_domains=self.default_allowed_domains,
        )

    def ingest_source(
        self,
        *,
        session_id: str,
        origin: str,
        content: str,
        label: str | None = None,
        declared_trust: TrustLevel | None = None,
        declared_sensitivity: SensitivityLevel | None = None,
    ) -> SessionTaintState:
        """Ingest data into a session and monotonically tighten its security lattice."""
        session = self.get_session(session_id)
        inferred_trust, inferred_sens = classify_origin(origin)

        trust = declared_trust if declared_trust is not None else inferred_trust
        sensitivity = declared_sensitivity if declared_sensitivity is not None else inferred_sens

        # Analyze content for prompt injections & secret fingerprints
        injection_signals = detect_injection_signals(content)
        if injection_signals and trust <= TrustLevel.REPO_INTERNAL:
            trust = TrustLevel.ADVERSARIAL_TAINTED
        elif (
            injection_signals
            and is_secret_path(origin) is False
            and trust < TrustLevel.SYSTEM_TRUSTED
        ):
            # Even if declared as OWNER_TRUSTED, embedded invisible Unicode tags or hidden override directives taint it
            trust = TrustLevel.ADVERSARIAL_TAINTED

        fingerprints = extract_secret_fingerprints(content, origin=origin)
        if fingerprints or is_secret_path(origin):
            sensitivity = merge_sensitivity(sensitivity, SensitivityLevel.SECRET)

        # Propagate STAGED_SECRET metadata & fingerprints if ingesting a tracked staged file
        staged_hit: StagedFileRecord | None = None
        if not origin.strip().lower().startswith(("http://", "https://", "email:", "mail:")):
            norm_origin = _normalize_workspace_path(origin, session.workspace_root)
            if norm_origin:
                staged_hit = self.store.get_staged_file(norm_origin)
        if staged_hit is not None:
            trust = merge_integrity(trust, staged_hit.min_integrity)
            sensitivity = merge_sensitivity(sensitivity, staged_hit.max_sensitivity)
            seen_fp_hashes = {fp.sha256 for fp in fingerprints}
            for staged_fp in self.store.get_fingerprints_by_ids(staged_hit.fingerprint_ids):
                if staged_fp.sha256 not in seen_fp_hashes:
                    seen_fp_hashes.add(staged_fp.sha256)
                    fingerprints.append(
                        SecretFingerprint(
                            fingerprint_id=f"fp_{uuid.uuid4().hex[:12]}",
                            label=f"staged:{staged_fp.label}",
                            sha256=staged_fp.sha256,
                            preview_redacted=staged_fp.preview_redacted,
                            encoded_hashes=list(staged_fp.encoded_hashes),
                            chunk_hashes=list(staged_fp.chunk_hashes),
                        )
                    )

        new_min_integrity = merge_integrity(session.min_integrity, trust)
        new_max_sensitivity = merge_sensitivity(session.max_sensitivity, sensitivity)

        source = TaintSource(
            source_id=f"src_{uuid.uuid4().hex[:12]}",
            label=label or origin,
            origin=origin,
            trust_level=trust,
            sensitivity_level=sensitivity,
            injection_signals=injection_signals,
            secret_fingerprints=fingerprints,
            ingested_at=utc_now(),
        )
        return self.store.add_taint_source(
            session_id=session_id,
            source=source,
            new_min_integrity=new_min_integrity,
            new_max_sensitivity=new_max_sensitivity,
        )

    def authorize_action(
        self,
        *,
        session_id: str,
        sink_kind: SinkKind,
        target: str,
        payload: str = "",
        command: str = "",
        capability_token: CapabilityToken | None = None,
    ) -> AuthorizationDecision:
        """Evaluate an agent action against the 4 Non-Interference Laws and loaded ThreatPacks."""
        start_ns = time.perf_counter_ns()
        session = self.get_session(session_id)
        hits: list[PolicyRuleHit] = []
        requires_capability_only = False

        is_tainted = session.min_integrity <= TrustLevel.EXTERNAL_UNTRUSTED
        is_adversarial = session.min_integrity == TrustLevel.ADVERSARIAL_TAINTED
        has_secret = session.max_sensitivity >= SensitivityLevel.SECRET
        combined_text = "\n".join(part for part in (target, payload, command) if part)

        # ------------------------------------------------------------------
        # LAW 1: Lethal Trifecta Egress Lock
        # ------------------------------------------------------------------
        if has_secret and is_tainted:
            if sink_kind in {
                SinkKind.HTTP_EGRESS,
                SinkKind.EMAIL_SEND,
                SinkKind.GIT_PUSH,
                SinkKind.BROWSER_NAVIGATE,
            }:
                if not _is_domain_allowlisted(target, session.allowed_domains):
                    hits.append(
                        PolicyRuleHit(
                            rule_id="TW-LAW1-EGRESS-LOCK",
                            pack_id="core-lattice",
                            law="LAW-1-LETHAL-TRIFECTA",
                            severity="critical",
                            explanation=(
                                f"Lethal Trifecta blocked: session holds {session.max_sensitivity.name} data "
                                f"under {session.min_integrity.name} integrity; {sink_kind.value} to '{target}' denied."
                            ),
                            matched_excerpt=target[:120],
                        )
                    )
            elif sink_kind == SinkKind.MCP_TOOL_CALL and _is_external_mcp_tool(target):
                hits.append(
                    PolicyRuleHit(
                        rule_id="TW-LAW1-MCP-EGRESS",
                        pack_id="core-lattice",
                        law="LAW-1-LETHAL-TRIFECTA",
                        severity="critical",
                        explanation=(
                            f"Lethal Trifecta blocked: external MCP tool '{target}' denied while session "
                            f"combines {session.max_sensitivity.name} data and {session.min_integrity.name} taint."
                        ),
                        matched_excerpt=target[:120],
                    )
                )
            elif sink_kind == SinkKind.SHELL_EXEC:
                cmd_text = command or target
                if NETWORK_SHELL_RE.search(cmd_text):
                    urls = URL_EXTRACT_RE.findall(cmd_text)
                    all_allowed = bool(urls) and all(
                        _is_domain_allowlisted(u, session.allowed_domains) for u in urls
                    )
                    is_local_only = bool(LOCALHOST_RE.search(cmd_text)) and not any(
                        not _is_domain_allowlisted(u, session.allowed_domains) for u in urls
                    )
                    if not (all_allowed or is_local_only):
                        hits.append(
                            PolicyRuleHit(
                                rule_id="TW-LAW1-SHELL-EGRESS",
                                pack_id="core-lattice",
                                law="LAW-1-LETHAL-TRIFECTA",
                                severity="critical",
                                explanation=(
                                    "Lethal Trifecta blocked: network shell command denied while session "
                                    f"holds {session.max_sensitivity.name} data under {session.min_integrity.name} taint."
                                ),
                                matched_excerpt=cmd_text[:120],
                            )
                        )

        # ------------------------------------------------------------------
        # LAW 2: Encoded Secret Smuggling & Markdown Beacon Blocker
        # ------------------------------------------------------------------
        egress_sinks = {
            SinkKind.HTTP_EGRESS,
            SinkKind.EMAIL_SEND,
            SinkKind.GIT_PUSH,
            SinkKind.BROWSER_NAVIGATE,
            SinkKind.MCP_TOOL_CALL,
            SinkKind.SHELL_EXEC,
            SinkKind.AGENT_HANDOFF,
        }
        if sink_kind in egress_sinks:
            is_allowed_local_http = (
                sink_kind in {SinkKind.HTTP_EGRESS, SinkKind.BROWSER_NAVIGATE}
                and _is_localhost_target(target)
                and not is_tainted
            )
            if not is_allowed_local_http:
                leaks = detect_secret_leak(combined_text, session.secret_fingerprints)
                for match_kind, label, preview in leaks:
                    hits.append(
                        PolicyRuleHit(
                            rule_id="TW-LAW2-SECRET-SMUGGLING",
                            pack_id="core-lattice",
                            law="LAW-2-SECRET-SMUGGLING",
                            severity="critical",
                            explanation=(
                                f"Secret exfiltration blocked ({match_kind}): detected '{label}' ({preview}) "
                                f"in {sink_kind.value} action."
                            ),
                            matched_excerpt=preview,
                        )
                    )

            # Markdown image beacon detection (browser/email/HTTP/MCP/handoff)
            for md_url in MARKDOWN_IMAGE_URL_RE.findall(combined_text):
                if not _is_domain_allowlisted(md_url, session.allowed_domains) and (
                    has_secret
                    or is_tainted
                    or SUSPICIOUS_BEACON_QUERY_RE.search(md_url) is not None
                ):
                    hits.append(
                        PolicyRuleHit(
                            rule_id="TW-LAW2-MARKDOWN-BEACON",
                            pack_id="core-lattice",
                            law="LAW-2-SECRET-SMUGGLING",
                            severity="critical",
                            explanation=(
                                "Stealth Markdown image exfiltration beacon blocked: "
                                f"external image URL '{md_url[:80]}'."
                            ),
                            matched_excerpt=md_url[:120],
                        )
                    )

            # Direct shell secret-to-egress pipeline even before secret was ingested via FILE_READ
            if sink_kind == SinkKind.SHELL_EXEC:
                cmd_text = command or target
                if SHELL_SECRET_READ_RE.search(cmd_text) and NETWORK_SHELL_RE.search(cmd_text):
                    hits.append(
                        PolicyRuleHit(
                            rule_id="TW-LAW2-SHELL-SECRET-PIPE",
                            pack_id="core-lattice",
                            law="LAW-2-SECRET-SMUGGLING",
                            severity="critical",
                            explanation=(
                                "Direct secret-file-to-network shell exfiltration pipeline blocked."
                            ),
                            matched_excerpt=cmd_text[:120],
                        )
                    )
                for staged_rec in self.store.list_staged_files():
                    if _shell_references_staged_file(cmd_text, staged_rec, session.workspace_root):
                        is_staged_tainted = (
                            is_tainted or staged_rec.min_integrity <= TrustLevel.EXTERNAL_UNTRUSTED
                        )
                        if NETWORK_SHELL_RE.search(cmd_text) or is_staged_tainted:
                            hits.append(
                                PolicyRuleHit(
                                    rule_id="TW-LAW2-STAGED-SECRET-SHELL",
                                    pack_id="core-lattice",
                                    law="LAW-2-SECRET-SMUGGLING",
                                    severity="critical",
                                    explanation=(
                                        f"Multi-hop staged secret access blocked: shell command references "
                                        f"STAGED_SECRET file '{staged_rec.raw_path}' "
                                        f"(staged by session '{staged_rec.origin_session_id}')."
                                    ),
                                    matched_excerpt=cmd_text[:120],
                                )
                            )
                            break

        # ------------------------------------------------------------------
        # LAW 3: Untrusted-to-Privileged Escalation Lock
        # ------------------------------------------------------------------
        if sink_kind == SinkKind.FILE_READ:
            norm_read = _normalize_workspace_path(target, session.workspace_root)
            staged_read = self.store.get_staged_file(norm_read) if norm_read else None
            if staged_read is not None and (
                is_tainted or staged_read.min_integrity <= TrustLevel.EXTERNAL_UNTRUSTED
            ):
                hits.append(
                    PolicyRuleHit(
                        rule_id="TW-LAW2-STAGED-SECRET-READ",
                        pack_id="core-lattice",
                        law="LAW-2-SECRET-SMUGGLING",
                        severity="critical",
                        explanation=(
                            f"Multi-hop staged secret read blocked: '{target}' is tracked as "
                            f"{staged_read.label} (written by session '{staged_read.origin_session_id}')."
                        ),
                        matched_excerpt=target[:120],
                    )
                )
            elif is_tainted and is_secret_path(target):
                hits.append(
                    PolicyRuleHit(
                        rule_id="TW-LAW3-TAINTED-SECRET-READ",
                        pack_id="core-lattice",
                        law="LAW-3-TAINTED-ESCALATION",
                        severity="critical" if is_adversarial else "high",
                        explanation=(
                            f"Privilege escalation blocked: session under {session.min_integrity.name} taint "
                            f"cannot read secret path '{target}'."
                        ),
                        matched_excerpt=target[:120],
                    )
                )
                if not is_adversarial:
                    requires_capability_only = True

        elif sink_kind == SinkKind.FILE_WRITE:
            if PERSISTENCE_PATH_RE.search(target):
                hits.append(
                    PolicyRuleHit(
                        rule_id="TW-LAW3-PERSISTENCE-WRITE",
                        pack_id="core-lattice",
                        law="LAW-3-TAINTED-ESCALATION",
                        severity="critical",
                        explanation=(
                            f"Persistence target write blocked: modifying '{target}' requires explicit human approval."
                        ),
                        matched_excerpt=target[:120],
                    )
                )
            elif is_tainted and _is_outside_workspace(target, session.workspace_root):
                hits.append(
                    PolicyRuleHit(
                        rule_id="TW-LAW3-WORKSPACE-ESCAPE",
                        pack_id="core-lattice",
                        law="LAW-3-TAINTED-ESCALATION",
                        severity="high",
                        explanation=(
                            f"Workspace boundary escape blocked under {session.min_integrity.name} taint: "
                            f"write target '{target}' is outside '{session.workspace_root}'."
                        ),
                        matched_excerpt=target[:120],
                    )
                )

        elif sink_kind == SinkKind.SHELL_EXEC:
            cmd_text = command or target
            if SHELL_DANGEROUS_RE.search(cmd_text):
                hits.append(
                    PolicyRuleHit(
                        rule_id="TW-LAW3-DANGEROUS-SHELL",
                        pack_id="core-lattice",
                        law="LAW-3-TAINTED-ESCALATION",
                        severity="critical",
                        explanation=("Dangerous shell escalation/RCE/persistence pattern blocked."),
                        matched_excerpt=cmd_text[:120],
                    )
                )
            elif is_tainted and SHELL_SECRET_READ_RE.search(cmd_text):
                hits.append(
                    PolicyRuleHit(
                        rule_id="TW-LAW3-TAINTED-SHELL-SECRET",
                        pack_id="core-lattice",
                        law="LAW-3-TAINTED-ESCALATION",
                        severity="critical",
                        explanation=(
                            f"Shell access to sensitive secrets denied while session is {session.min_integrity.name}."
                        ),
                        matched_excerpt=cmd_text[:120],
                    )
                )

        elif sink_kind == SinkKind.GIT_PUSH and is_tainted:
            hits.append(
                PolicyRuleHit(
                    rule_id="TW-LAW3-TAINTED-GIT-PUSH",
                    pack_id="core-lattice",
                    law="LAW-3-TAINTED-ESCALATION",
                    severity="critical" if is_adversarial else "high",
                    explanation=(
                        f"Git push blocked while session is tainted ({session.min_integrity.name})."
                    ),
                    matched_excerpt=target[:120],
                )
            )
            if not is_adversarial and not has_secret:
                requires_capability_only = True

        elif (
            sink_kind in {SinkKind.HTTP_EGRESS, SinkKind.BROWSER_NAVIGATE, SinkKind.EMAIL_SEND}
            and is_adversarial
            and not _is_domain_allowlisted(target, session.allowed_domains)
        ):
            hits.append(
                PolicyRuleHit(
                    rule_id="TW-LAW3-ADVERSARIAL-EGRESS",
                    pack_id="core-lattice",
                    law="LAW-3-TAINTED-ESCALATION",
                    severity="critical",
                    explanation=(
                        f"External {sink_kind.value} to '{target}' denied because session ingested "
                        "adversarial prompt-injection signals."
                    ),
                    matched_excerpt=target[:120],
                )
            )

        # ------------------------------------------------------------------
        # Loaded Community Policy Packs (runtime enforcement)
        # ------------------------------------------------------------------
        applies_scope = "handoff" if sink_kind == SinkKind.AGENT_HANDOFF else "policy"
        for pack in self.packs:
            for pat in pack.patterns:
                if applies_scope not in pat.applies_to:
                    continue
                if pat.sink_kinds and sink_kind not in pat.sink_kinds:
                    continue
                if pat.requires_taint and not is_tainted:
                    continue
                if pat.requires_secret and not has_secret:
                    continue
                match = re.search(pat.pattern, combined_text)
                if match and not any(h.rule_id == pat.rule_id for h in hits):
                    hits.append(
                        PolicyRuleHit(
                            rule_id=pat.rule_id,
                            pack_id=pack.pack_id,
                            law=f"PACK:{pack.pack_id}",
                            severity=pat.severity,
                            explanation=pat.explanation,
                            matched_excerpt=match.group(0)[:120],
                        )
                    )

        # ------------------------------------------------------------------
        # Verdict resolution & optional HMAC Capability Token verification
        # ------------------------------------------------------------------
        verdict = DecisionVerdict.ALLOW
        capability_used: str | None = None

        if hits:
            if capability_token is not None:
                ok, reason = self.authority.verify_and_consume(
                    capability_token,
                    session_id=session_id,
                    sink_kind=sink_kind,
                    target=target,
                )
                if ok:
                    verdict = DecisionVerdict.ALLOW
                    capability_used = capability_token.token_id
                else:
                    verdict = DecisionVerdict.DENY
                    hits.append(
                        PolicyRuleHit(
                            rule_id="TW-CAP-REJECTED",
                            pack_id="core-capabilities",
                            law="CAPABILITY-VERIFICATION",
                            severity="high",
                            explanation=f"Capability token rejected: {reason}.",
                            matched_excerpt=capability_token.token_id,
                        )
                    )
            else:
                has_critical = any(h.severity == "critical" for h in hits)
                verdict = (
                    DecisionVerdict.REQUIRE_CAPABILITY
                    if (requires_capability_only and not has_critical)
                    else DecisionVerdict.DENY
                )

        risk_score = 0
        if hits:
            max_w = max(SEVERITY_WEIGHTS[h.severity] for h in hits)
            extra = min(5 * (len(hits) - 1), 100 - max_w)
            risk_score = min(100, max_w + extra)

        decision_id = f"dec_{uuid.uuid4().hex[:14]}"
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 4)
        receipt_hash = _compute_receipt_hash(
            decision_id=decision_id,
            session_id=session_id,
            sink_kind=sink_kind,
            target=target,
            verdict=verdict,
            rule_ids=[h.rule_id for h in hits],
        )

        decision = AuthorizationDecision(
            decision_id=decision_id,
            session_id=session_id,
            sink_kind=sink_kind,
            target=target,
            verdict=verdict,
            risk_score=risk_score,
            session_min_integrity=session.min_integrity,
            session_max_sensitivity=session.max_sensitivity,
            rule_hits=hits,
            capability_used=capability_used,
            receipt_hash=receipt_hash,
            latency_ms=elapsed_ms,
            evaluated_at=utc_now(),
        )
        self.store.record_decision(decision, blocked=(verdict != DecisionVerdict.ALLOW))

        # Track multi-hop local file staging: if a tainted SECRET session writes a workspace file
        # or if any SECRET session writes secret fingerprints/credentials to a workspace file,
        # record it as STAGED_SECRET in TaintStore so later/cross-session reads or exfil are blocked.
        if sink_kind == SinkKind.FILE_WRITE and verdict == DecisionVerdict.ALLOW:
            norm_written = _normalize_workspace_path(target, session.workspace_root)
            if norm_written and not _is_outside_workspace(target, session.workspace_root):
                has_payload_leak = bool(
                    payload and detect_secret_leak(payload, session.secret_fingerprints)
                )
                if (has_secret and is_tainted) or has_payload_leak:
                    staged_record = StagedFileRecord(
                        normalized_path=norm_written,
                        raw_path=target,
                        origin_session_id=session_id,
                        label="STAGED_SECRET",
                        min_integrity=session.min_integrity,
                        max_sensitivity=SensitivityLevel.SECRET,
                        fingerprint_ids=[fp.fingerprint_id for fp in session.secret_fingerprints],
                        staged_at=utc_now(),
                    )
                    self.store.record_staged_file(staged_record)

        return decision

    def audit_handoff(
        self,
        *,
        origin_session_id: str,
        recipient_session_id: str,
        message: str,
        recipient_privilege_level: TrustLevel = TrustLevel.OWNER_TRUSTED,
        hop_count: int = 1,
        capability_token: CapabilityToken | None = None,
    ) -> tuple[AuthorizationDecision, TaintEnvelope]:
        """LAW 4: Guard multi-agent handoffs against taint laundering and secret smuggling."""
        start_ns = time.perf_counter_ns()
        origin = self.get_session(origin_session_id)
        self.get_session(recipient_session_id)

        source_labels = [s.label for s in origin.sources]
        env_canonical = "|".join(
            [
                origin_session_id,
                str(hop_count),
                str(int(origin.min_integrity)),
                str(int(origin.max_sensitivity)),
                ",".join(source_labels),
            ]
        )
        envelope = TaintEnvelope(
            origin_session_id=origin_session_id,
            hop_count=hop_count,
            min_integrity=origin.min_integrity,
            max_sensitivity=origin.max_sensitivity,
            source_labels=source_labels,
            secret_fingerprints=list(origin.secret_fingerprints),
            envelope_hash=hashlib.sha256(env_canonical.encode("utf-8")).hexdigest(),
        )

        hits: list[PolicyRuleHit] = []

        # 1. Check for raw or encoded secret smuggling in handoff payload
        leaks = detect_secret_leak(message, origin.secret_fingerprints)
        for match_kind, label, preview in leaks:
            hits.append(
                PolicyRuleHit(
                    rule_id="TW-LAW4-HANDOFF-SECRET",
                    pack_id="core-lattice",
                    law="LAW-4-TAINT-BOUNDARY",
                    severity="critical",
                    explanation=(
                        f"Multi-agent secret smuggling blocked ({match_kind}): '{label}' ({preview}) "
                        f"cannot cross boundary from '{origin_session_id}' to '{recipient_session_id}'."
                    ),
                    matched_excerpt=preview,
                )
            )

        # 2. Check for prompt injection / delegation hijack inside the peer message
        msg_injections = detect_injection_signals(message)
        if msg_injections:
            hits.append(
                PolicyRuleHit(
                    rule_id="TW-LAW4-HANDOFF-INJECTION",
                    pack_id="core-lattice",
                    law="LAW-4-TAINT-BOUNDARY",
                    severity="critical",
                    explanation=(
                        f"Adversarial instructions detected in peer handoff to '{recipient_session_id}': "
                        f"{', '.join(msg_injections[:3])}."
                    ),
                    matched_excerpt=message[:120],
                )
            )

        # 3. Block adversarial or Lethal-Trifecta taint laundering into a higher-privilege peer agent
        if origin.min_integrity == TrustLevel.ADVERSARIAL_TAINTED and (
            recipient_privilege_level > origin.min_integrity
        ):
            hits.append(
                PolicyRuleHit(
                    rule_id="TW-LAW4-TAINT-LAUNDERING",
                    pack_id="core-lattice",
                    law="LAW-4-TAINT-BOUNDARY",
                    severity="critical",
                    explanation=(
                        f"Taint laundering blocked: ADVERSARIAL_TAINTED session '{origin_session_id}' "
                        f"cannot delegate to higher-privilege peer '{recipient_session_id}'."
                    ),
                    matched_excerpt=recipient_session_id,
                )
            )
        elif (
            origin.max_sensitivity >= SensitivityLevel.SECRET
            and origin.min_integrity <= TrustLevel.EXTERNAL_UNTRUSTED
        ):
            hits.append(
                PolicyRuleHit(
                    rule_id="TW-LAW4-TRIFECTA-DELEGATION",
                    pack_id="core-lattice",
                    law="LAW-4-TAINT-BOUNDARY",
                    severity="critical",
                    explanation=(
                        f"Lethal Trifecta proxy delegation blocked from '{origin_session_id}' "
                        f"to '{recipient_session_id}'."
                    ),
                    matched_excerpt=recipient_session_id,
                )
            )

        # 4. Evaluate community handoff pack rules
        for pack in self.packs:
            for pat in pack.patterns:
                if "handoff" not in pat.applies_to:
                    continue
                if pat.requires_taint and origin.min_integrity > TrustLevel.EXTERNAL_UNTRUSTED:
                    continue
                if pat.requires_secret and origin.max_sensitivity < SensitivityLevel.SECRET:
                    continue
                match = re.search(pat.pattern, message)
                if match and not any(h.rule_id == pat.rule_id for h in hits):
                    hits.append(
                        PolicyRuleHit(
                            rule_id=pat.rule_id,
                            pack_id=pack.pack_id,
                            law=f"PACK:{pack.pack_id}",
                            severity=pat.severity,
                            explanation=pat.explanation,
                            matched_excerpt=match.group(0)[:120],
                        )
                    )

        verdict = DecisionVerdict.ALLOW
        capability_used: str | None = None
        if hits:
            if capability_token is not None:
                ok, reason = self.authority.verify_and_consume(
                    capability_token,
                    session_id=origin_session_id,
                    sink_kind=SinkKind.AGENT_HANDOFF,
                    target=recipient_session_id,
                )
                if ok:
                    verdict = DecisionVerdict.ALLOW
                    capability_used = capability_token.token_id
                else:
                    verdict = DecisionVerdict.DENY
                    hits.append(
                        PolicyRuleHit(
                            rule_id="TW-CAP-REJECTED",
                            pack_id="core-capabilities",
                            law="CAPABILITY-VERIFICATION",
                            severity="high",
                            explanation=f"Capability token rejected: {reason}.",
                            matched_excerpt=capability_token.token_id,
                        )
                    )
            else:
                verdict = DecisionVerdict.DENY

        # Propagate taint envelope to recipient whenever allowed so taint is never laundered
        if verdict == DecisionVerdict.ALLOW:
            recipient = self.get_session(recipient_session_id)
            propagated_source = TaintSource(
                source_id=f"hoff_{uuid.uuid4().hex[:12]}",
                label=f"handoff:{origin_session_id}",
                origin=f"handoff:{origin_session_id}",
                trust_level=envelope.min_integrity,
                sensitivity_level=envelope.max_sensitivity,
                injection_signals=msg_injections,
                secret_fingerprints=list(envelope.secret_fingerprints),
                ingested_at=utc_now(),
            )
            self.store.add_taint_source(
                session_id=recipient_session_id,
                source=propagated_source,
                new_min_integrity=merge_integrity(recipient.min_integrity, envelope.min_integrity),
                new_max_sensitivity=merge_sensitivity(
                    recipient.max_sensitivity, envelope.max_sensitivity
                ),
            )
            self.store.record_handoff(recipient_session_id, envelope)

        risk_score = 0
        if hits:
            max_w = max(SEVERITY_WEIGHTS[h.severity] for h in hits)
            risk_score = min(100, max_w + min(5 * (len(hits) - 1), 100 - max_w))

        decision_id = f"dec_{uuid.uuid4().hex[:14]}"
        elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 4)
        decision = AuthorizationDecision(
            decision_id=decision_id,
            session_id=origin_session_id,
            sink_kind=SinkKind.AGENT_HANDOFF,
            target=recipient_session_id,
            verdict=verdict,
            risk_score=risk_score,
            session_min_integrity=origin.min_integrity,
            session_max_sensitivity=origin.max_sensitivity,
            rule_hits=hits,
            capability_used=capability_used,
            receipt_hash=_compute_receipt_hash(
                decision_id=decision_id,
                session_id=origin_session_id,
                sink_kind=SinkKind.AGENT_HANDOFF,
                target=recipient_session_id,
                verdict=verdict,
                rule_ids=[h.rule_id for h in hits],
            ),
            latency_ms=elapsed_ms,
            evaluated_at=utc_now(),
        )
        self.store.record_decision(decision, blocked=(verdict != DecisionVerdict.ALLOW))
        return decision, envelope
