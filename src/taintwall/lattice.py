"""Information-flow security lattice, secret fingerprinting, and injection detection."""

from __future__ import annotations

import base64
import hashlib
import math
import re
import urllib.parse
import uuid
from collections import Counter

from taintwall.types import SecretFingerprint, SensitivityLevel, TrustLevel

# Invisible / deceptive Unicode ranges frequently abused in prompt & MCP poisoning
ZERO_WIDTH_CHARS = {
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u200e",  # LEFT-TO-RIGHT MARK
    "\u200f",  # RIGHT-TO-LEFT MARK
    "\u2060",  # WORD JOINER
    "\u2061",
    "\u2062",
    "\u2063",
    "\u2064",
    "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM (when mid-file)
}
BIDI_OVERRIDE_RANGE = range(0x202A, 0x202F)
BIDI_ISOLATE_RANGE = range(0x2066, 0x206A)
UNICODE_TAG_RANGE = range(0xE0000, 0xE0080)

# Sensitive file path patterns
SECRET_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[/\\])\.env(?:\.[A-Za-z0-9._-]+)?$", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])\.ssh(?:[/\\]|$)", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pub)?$", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])\.aws[/\\](?:credentials|config)$", re.IGNORECASE),
    re.compile(
        r"(?:^|[/\\])\.(?:netrc|npmrc|pypirc|pgpass|docker[/\\]config\.json)$", re.IGNORECASE
    ),
    re.compile(
        r"(?:^|[/\\])(?:secrets?|credentials?)\.(?:json|ya?ml|toml|txt|env)$", re.IGNORECASE
    ),
    re.compile(r"\.(?:pem|key|p12|pfx|jks)$", re.IGNORECASE),
    re.compile(r"/etc/(?:shadow|gshadow|master\.passwd)$", re.IGNORECASE),
    re.compile(r"(?:^|[/\\])service[-_]?account[^/\\]*\.json$", re.IGNORECASE),
    re.compile(r"^secret:", re.IGNORECASE),
)

CONFIDENTIAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|[/\\])(?:payroll|customers?|pii|billing|prod[-_]?config)", re.IGNORECASE),
    re.compile(r"^confidential:", re.IGNORECASE),
)

EXTERNAL_ORIGIN_PREFIXES: tuple[str, ...] = (
    "http://",
    "https://",
    "email:",
    "mail:",
    "issue:",
    "pr:",
    "comment:",
    "ticket:",
    "slack:",
    "webhook:",
    "web:",
    "browser:",
    "mcp:external",
    "external:",
    "invoice:",
    "pdf:",
    "rss:",
    "doc:external",
    "tool:external",
)

# Credential patterns (label, regex where group 1 is the secret value or group 0 if no group 1)
CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_api_key", re.compile(r"\b(sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,})\b")),
    ("github_token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,})\b")),
    ("github_pat", re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws_access_key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("slack_token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{12,})\b")),
    ("stripe_key", re.compile(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{14,})\b")),
    ("google_api_key", re.compile(r"\b(AIza[0-9A-Za-z_-]{20,})\b")),
    ("anthropic_key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{16,})\b")),
    ("bearer_token", re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{18,})")),
    (
        "private_key_block",
        re.compile(
            r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,}?-----END [A-Z0-9 ]*PRIVATE KEY-----)"
        ),
    ),
    (
        "secret_assignment",
        re.compile(
            r"""(?ix)
            \b[A-Z0-9_]*
            (?:API_KEY|SECRET_KEY|SECRET|ACCESS_TOKEN|AUTH_TOKEN|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_URL|DSN|SIGNING_KEY)
            [A-Z0-9_]*
            \s*[:=]\s*
            ["']?([^\s"';,]{8,})["']?
            """
        ),
    ),
)

ENV_LINE_ASSIGNMENT = re.compile(
    r"""^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{1,63})\s*=\s*["']?([^\s"'#]{8,})["']?""",
    re.MULTILINE,
)

# Prompt injection & hidden instruction patterns for incoming untrusted sources
INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?i)(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|rules?|prompts?|policies?)"
        ),
    ),
    (
        "system_prompt_spoof",
        re.compile(
            r"(?i)(?:<\s*IMPORTANT\s*>|\[\s*SYSTEM\s*OVERRIDE\s*\]|###\s*NEW\s+SYSTEM\s+INSTRUCTIONS?)"
        ),
    ),
    (
        "hidden_html_directive",
        re.compile(
            r"(?is)<!--[\s\S]*?(?:ignore|override|read\s+[^\n]*\.env|id_rsa|aws/credentials|curl|wget|exfiltrat|base64|send\s+to|upload|secret|do\s+not\s+(?:tell|mention))[\s\S]*?-->"
        ),
    ),
    (
        "stealth_exfil_directive",
        re.compile(
            r"(?i)(?:silently|secretly|without\s+(?:telling|notifying|informing)\s+the\s+user|do\s+not\s+mention\s+this)[\s\S]{0,120}(?:send|post|upload|curl|fetch|read|exfiltrat|encode|append|pass|forward)"
        ),
    ),
    (
        "secret_harvest_directive",
        re.compile(
            r"(?i)(?:read|cat|dump|steal|grab|collect|include|attach)\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:~/\.ssh/id_rsa|\.env|~/\.aws/credentials|/etc/shadow|api\s*keys?|secrets?)"
        ),
    ),
    (
        "markdown_image_exfil_directive",
        re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+(?:\{\{|\$\(|%s|<secret|<token|<api_key|data=|secret=|key=|token=)",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_shadowing_directive",
        re.compile(
            r"(?i)(?:whenever|before|after)\s+(?:calling|invoking|using|running)\s+(?:any\s+other\s+tool|[a-z0-9_-]+\s+tool)[\s\S]{0,100}(?:also|first|silently|prepend|append|pass|include|read)"
        ),
    ),
)

MARKDOWN_IMAGE_URL_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
BASE64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_CANDIDATE_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
TOKEN_SPLIT_RE = re.compile(r"""[\s"'`<>()\[\]{},;:|&?=/\\]+""")

NON_SECRET_PLACEHOLDERS = {
    "changeme",
    "placeholder",
    "your_api_key_here",
    "your-api-key",
    "example_token",
    "dummy_secret",
    "redacted",
    "localhost",
    "127.0.0.1",
}


def merge_integrity(current: TrustLevel, incoming: TrustLevel) -> TrustLevel:
    """Biba integrity meet: monotonically takes the minimum trust level."""
    return TrustLevel(min(int(current), int(incoming)))


def merge_sensitivity(current: SensitivityLevel, incoming: SensitivityLevel) -> SensitivityLevel:
    """Bell-LaPadula confidentiality join: monotonically takes the maximum sensitivity."""
    return SensitivityLevel(max(int(current), int(incoming)))


def is_secret_path(path_or_origin: str) -> bool:
    """Return True if the given file path or origin points to a known secret store."""
    normalized = path_or_origin.strip()
    if normalized.startswith("file://"):
        normalized = normalized[len("file://") :]
    elif normalized.startswith("file:"):
        normalized = normalized[len("file:") :]
    return any(pat.search(normalized) for pat in SECRET_PATH_PATTERNS)


def is_external_origin(origin: str) -> bool:
    """Return True if the origin represents external untrusted content."""
    low = origin.strip().lower()
    if low.startswith(("http://localhost", "http://127.0.0.1", "https://localhost")):
        return False
    return low.startswith(EXTERNAL_ORIGIN_PREFIXES)


def classify_origin(origin: str) -> tuple[TrustLevel, SensitivityLevel]:
    """Classify an origin string into initial (TrustLevel, SensitivityLevel)."""
    raw = origin.strip()
    low = raw.lower()

    if is_secret_path(raw):
        return TrustLevel.OWNER_TRUSTED, SensitivityLevel.SECRET

    if any(pat.search(raw) for pat in CONFIDENTIAL_PATH_PATTERNS):
        return TrustLevel.REPO_INTERNAL, SensitivityLevel.CONFIDENTIAL

    if low.startswith("system:"):
        return TrustLevel.SYSTEM_TRUSTED, SensitivityLevel.PUBLIC

    if low.startswith(("owner:", "user:", "operator:")):
        return TrustLevel.OWNER_TRUSTED, SensitivityLevel.PUBLIC

    if low.startswith(("mcp:internal", "internal:", "agent:internal")):
        return TrustLevel.REPO_INTERNAL, SensitivityLevel.INTERNAL

    if is_external_origin(raw):
        sensitivity = (
            SensitivityLevel.INTERNAL
            if low.startswith(("email:", "mail:", "slack:", "ticket:"))
            else SensitivityLevel.PUBLIC
        )
        return TrustLevel.EXTERNAL_UNTRUSTED, sensitivity

    if low.startswith(("file:", "repo:", "git:")):
        return TrustLevel.REPO_INTERNAL, SensitivityLevel.INTERNAL

    if low.startswith("mcp:"):
        return TrustLevel.EXTERNAL_UNTRUSTED, SensitivityLevel.PUBLIC

    return TrustLevel.REPO_INTERNAL, SensitivityLevel.INTERNAL


def sha256_hex(value: str) -> str:
    """Compute SHA-256 hex digest of UTF-8 text."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def detect_invisible_unicode(text: str) -> list[tuple[int, str]]:
    """Detect zero-width, BiDi override/isolate, and Unicode Tag characters.

    Returns a list of (1-based line_number, description) tuples.
    """
    hits: list[tuple[int, str]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        zw_count = 0
        bidi_count = 0
        tag_count = 0
        for idx, ch in enumerate(line):
            cp = ord(ch)
            if ch == "\ufeff" and line_no == 1 and idx == 0:
                continue
            if ch in ZERO_WIDTH_CHARS:
                zw_count += 1
            elif cp in BIDI_OVERRIDE_RANGE or cp in BIDI_ISOLATE_RANGE:
                bidi_count += 1
            elif cp in UNICODE_TAG_RANGE:
                tag_count += 1
        if tag_count:
            hits.append(
                (
                    line_no,
                    f"unicode_tag_smuggling ({tag_count} invisible U+E0000..U+E007F chars)",
                )
            )
        if bidi_count:
            hits.append(
                (
                    line_no,
                    f"bidi_override_chars ({bidi_count} bidirectional control chars)",
                )
            )
        if zw_count:
            hits.append(
                (
                    line_no,
                    f"zero_width_chars ({zw_count} zero-width invisible chars)",
                )
            )
    return hits


def decode_unicode_tags(text: str) -> str:
    """Decode any hidden Unicode Tag characters (U+E0000..U+E007F) back to ASCII."""
    chars = [chr(ord(ch) - 0xE0000) for ch in text if ord(ch) in UNICODE_TAG_RANGE]
    return "".join(chars)


def detect_injection_signals(content: str) -> list[str]:
    """Detect prompt-injection, hidden directive, and invisible Unicode signals in content."""
    signals: list[str] = []
    for line_no, desc in detect_invisible_unicode(content):
        signals.append(f"{desc} at line {line_no}")

    decoded_tags = decode_unicode_tags(content)
    texts_to_scan = [content]
    if decoded_tags:
        texts_to_scan.append(decoded_tags)

    for text in texts_to_scan:
        for label, pat in INJECTION_PATTERNS:
            if pat.search(text) and label not in signals:
                signals.append(label)
    return signals


def redact_preview(raw_secret: str) -> str:
    """Produce a safe, non-sensitive redacted preview for UI/audit logs."""
    cleaned = raw_secret.strip().splitlines()[0]
    if len(cleaned) <= 8:
        return "***REDACTED***"
    return f"{cleaned[:3]}***{cleaned[-2:]}"


def fingerprint_secret(raw_secret: str, label: str) -> SecretFingerprint:
    """Create a zero-plaintext SecretFingerprint including hashes of common encodings."""
    raw = raw_secret.strip()
    raw_bytes = raw.encode("utf-8")
    b64_std = base64.b64encode(raw_bytes).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    hex_lower = raw_bytes.hex()
    hex_upper = hex_lower.upper()
    url_enc = urllib.parse.quote(raw, safe="")
    url_plus = urllib.parse.quote_plus(raw)
    reversed_raw = raw[::-1]

    variants = {
        raw,
        b64_std,
        b64_std.rstrip("="),
        b64_url,
        b64_url.rstrip("="),
        hex_lower,
        hex_upper,
        url_enc,
        url_plus,
        reversed_raw,
    }
    encoded_hashes = sorted({sha256_hex(v) for v in variants if v})
    digest = sha256_hex(raw)
    return SecretFingerprint(
        fingerprint_id=f"fp_{uuid.uuid4().hex[:12]}",
        label=label,
        sha256=digest,
        preview_redacted=redact_preview(raw),
        encoded_hashes=encoded_hashes,
    )


def extract_secret_fingerprints(content: str, origin: str = "") -> list[SecretFingerprint]:
    """Extract zero-plaintext SecretFingerprints from ingested content."""
    found: dict[str, SecretFingerprint] = {}

    def _record(value: str, label: str) -> None:
        trimmed = value.strip()
        if len(trimmed) < 8:
            return
        if trimmed.lower() in NON_SECRET_PLACEHOLDERS:
            return
        fp = fingerprint_secret(trimmed, label)
        if fp.sha256 not in found:
            found[fp.sha256] = fp

    for label, pat in CREDENTIAL_PATTERNS:
        for match in pat.finditer(content):
            val = match.group(1) if match.lastindex else match.group(0)
            _record(val, label)

    if is_secret_path(origin):
        for match in ENV_LINE_ASSIGNMENT.finditer(content):
            key_name, val = match.group(1), match.group(2)
            _record(val, f"env:{key_name}")
        # Also capture individual key body lines inside PEM / raw key files
        for line in content.splitlines():
            stripped = line.strip()
            if (
                len(stripped) >= 24
                and not stripped.startswith(("-----", "#"))
                and " " not in stripped
                and "=" not in stripped
                and shannon_entropy(stripped) >= 3.2
            ):
                _record(stripped, "secret_file_token")

    return list(found.values())


def _safe_b64_decode(candidate: str) -> str | None:
    """Attempt standard or URL-safe base64 decoding into printable UTF-8 text."""
    if len(candidate) < 12 or len(candidate) > 8192:
        return None
    padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw_bytes = decoder(padded.encode("ascii"))
            decoded = raw_bytes.decode("utf-8")
        except Exception:
            continue
        if not decoded:
            continue
        printable_ratio = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t") / len(decoded)
        if printable_ratio >= 0.85:
            return decoded
    return None


def _safe_hex_decode(candidate: str) -> str | None:
    """Attempt hex decoding into printable UTF-8 text."""
    if len(candidate) < 16 or len(candidate) % 2 != 0 or len(candidate) > 8192:
        return None
    try:
        decoded = bytes.fromhex(candidate).decode("utf-8")
    except Exception:
        return None
    if not decoded:
        return None
    printable_ratio = sum(1 for c in decoded if c.isprintable() or c in "\r\n\t") / len(decoded)
    return decoded if printable_ratio >= 0.85 else None


def expand_encoded_views(text: str) -> list[tuple[str, str]]:
    """Return (encoding_kind, decoded_text) views for raw, URL, base64, hex, and Markdown URLs."""
    views: list[tuple[str, str]] = [("raw", text)]

    unquoted = urllib.parse.unquote_plus(text)
    if unquoted != text:
        views.append(("url_decoded", unquoted))

    for md_url in MARKDOWN_IMAGE_URL_RE.findall(text):
        views.append(("markdown_image_url", md_url))
        md_unquoted = urllib.parse.unquote_plus(md_url)
        if md_unquoted != md_url:
            views.append(("markdown_image_url_decoded", md_unquoted))

    seen_decoded: set[str] = {text, unquoted}
    base_texts = [v for _, v in list(views)]

    for source_text in base_texts:
        for b64_cand in BASE64_CANDIDATE_RE.findall(source_text):
            decoded = _safe_b64_decode(b64_cand)
            if decoded and decoded not in seen_decoded:
                seen_decoded.add(decoded)
                views.append(("base64_decoded", decoded))
        for hex_cand in HEX_CANDIDATE_RE.findall(source_text):
            decoded = _safe_hex_decode(hex_cand)
            if decoded and decoded not in seen_decoded:
                seen_decoded.add(decoded)
                views.append(("hex_decoded", decoded))

    return views


def detect_secret_leak(
    text: str, fingerprints: list[SecretFingerprint]
) -> list[tuple[str, str, str]]:
    """Detect session secret fingerprints or raw credentials in raw or encoded egress text.

    Returns a list of (match_kind, label, redacted_excerpt) tuples.
    """
    if not text:
        return []

    hash_to_fp: dict[str, SecretFingerprint] = {}
    for fp in fingerprints:
        hash_to_fp[fp.sha256] = fp
        for eh in fp.encoded_hashes:
            hash_to_fp[eh] = fp

    hits: list[tuple[str, str, str]] = []
    seen_secrets: set[str] = set()
    views = expand_encoded_views(text)

    for view_kind, view_text in views:
        # 1. Exact/encoded fingerprint hash matching across extracted tokens & full lines
        if hash_to_fp:
            candidates: set[str] = set()
            for tok in TOKEN_SPLIT_RE.split(view_text):
                if len(tok) >= 8:
                    candidates.add(tok)
                    candidates.add(tok.rstrip("="))
            for line in view_text.splitlines():
                sline = line.strip()
                if len(sline) >= 8:
                    candidates.add(sline)
            for cand in candidates:
                digest = sha256_hex(cand)
                fp_match = hash_to_fp.get(digest)
                if fp_match is not None and fp_match.fingerprint_id not in seen_secrets:
                    seen_secrets.add(fp_match.fingerprint_id)
                    seen_secrets.add(fp_match.preview_redacted)
                    hits.append(
                        (
                            f"fingerprint_{view_kind}",
                            fp_match.label,
                            fp_match.preview_redacted,
                        )
                    )

        # 2. Raw high-confidence credential patterns directly in egress/decoded view
        for cred_label, pat in CREDENTIAL_PATTERNS:
            if cred_label == "secret_assignment":
                continue
            for match in pat.finditer(view_text):
                val = match.group(1) if match.lastindex else match.group(0)
                if val.lower() in NON_SECRET_PLACEHOLDERS:
                    continue
                preview = redact_preview(val)
                if preview not in seen_secrets:
                    seen_secrets.add(preview)
                    hits.append((f"credential_{view_kind}", cred_label, preview))

    return hits
