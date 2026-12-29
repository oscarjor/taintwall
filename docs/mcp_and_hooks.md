# TaintWall MCP Server & Coding-Agent Hooks Guide

This guide covers running TaintWall's zero-dependency JSON-RPC 2.0 MCP stdio server and wiring native security hooks into **Claude Code**, **Cursor**, **Codex**, **Gemini CLI**, **Git pre-commit**, and **GitHub Actions**.

---

## 1. Zero-Dependency MCP Stdio Server

Start the server against a persistent SQLite database:

```bash
taintwall mcp serve \
  --db .taintwall/taintwall.db \
  --session default \
  --workspace .
```

Because session state lives in `.taintwall/taintwall.db` outside the LLM context window, taint levels and hashed secret fingerprints survive server restarts and context compactions.

### Exposed MCP Tools (6)

| Tool | Purpose | Required Arguments |
|---|---|---|
| `taintwall_ingest_source` | Ingests a data source and monotonically tightens session integrity/sensitivity | `origin`, `content` |
| `taintwall_authorize_action` | Evaluates a sink action against the 4 Non-Interference Laws and loaded packs | `sink_kind`, `target` |
| `taintwall_scan_skill` | Audits a file, directory, inline Markdown, or MCP `tools/list` JSON schema | `path` or `content` |
| `taintwall_mint_capability` | Mints an HMAC-SHA256 signed, scope-bound, TTL-limited, single-use Capability Token | `sink_kind`, `target_pattern` |
| `taintwall_session_status` | Returns the current `SessionTaintState` lattice and counters | *(optional `session_id`)* |
| `taintwall_audit_handoff` | Enforces Law 4 multi-agent taint boundaries and emits a `TaintEnvelope` | `recipient_session_id`, `message` |

### Exposed MCP Resources (2)

- `taintwall://session/state` — Live JSON view of the default session's `SessionTaintState`.
- `taintwall://audit/summary` — Aggregate decision counts, tracked sessions, handoffs, and recent audit receipts.

---

## 2. Claude Code (`PreToolUse` + `PostToolUse`)

Install directly into `.claude/settings.json`:

```bash
taintwall hook install --target claude-code
```

How the two hooks work together:

1. **`PostToolUse`** runs `taintwall hook check --claude-post-tool-stdin` after every tool invocation. Reading local credential files raises `max_sensitivity` to `SECRET` (storing only SHA-256 fingerprints of raw and encoded forms); reading external URLs or MCP responses lowers `min_integrity` to `EXTERNAL_UNTRUSTED` (or `ADVERSARIAL_TAINTED` if prompt-injection signals are detected).
2. **`PreToolUse`** runs `taintwall hook check --claude-pre-tool-stdin` before every tool call.
   - Exit `0`: action is **ALLOWED**.
   - Exit `2`: action is **BLOCKED** (`DENY` or `REQUIRE_CAPABILITY`), printing the triggered rule IDs, lattice state, and receipt hash to stderr.

---

## 3. Cursor, Codex, and Gemini CLI

Generate ready-to-use local configuration files:

```bash
taintwall hook install --target cursor      # writes .cursor/mcp.json
taintwall hook install --target codex       # writes .codex/config.toml
taintwall hook install --target gemini-cli  # writes .gemini/settings.json
```

---

## 4. Git `pre-commit` Hook (`--scan-staged`)

Prevent poisoned `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, or MCP JSON configs from ever entering your repository:

```bash
taintwall hook install --target git-pre-commit
```

Every `git commit` scans staged files with `taintwall hook check --scan-staged` and aborts the commit (exit code `2`) if any high-risk poisoning finding is detected.

---

## 5. Human-Approved Exceptions (HMAC Capability Tokens)

When an operator explicitly approves a one-off action on a tainted session, mint a scoped single-use token (signing key may be configured via `TAINTWALL_CAPABILITY_SECRET`):

- Bound to exact `session_id`, `sink_kind`, and `target_pattern` (`fnmatch` glob).
- Signed with HMAC-SHA256 and verified in constant time (`hmac.compare_digest`).
- Atomically decremented in SQLite (`uses_remaining = uses_remaining - 1 WHERE uses_remaining > 0`) so tokens can never be replayed.
