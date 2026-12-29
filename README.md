# TaintWall

**Deterministic Information-Flow Firewall & Skill/MCP Scanner for AI Agents — Stop the Lethal Trifecta without an LLM judge.**

[![CI](https://github.com/oscarjor/taintwall/actions/workflows/ci.yml/badge.svg)](https://github.com/oscarjor/taintwall/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Core Dependencies](https://img.shields.io/badge/deps-pydantic%20%2B%20stdlib-emerald.svg)](pyproject.toml)

---

Prompt-injection "LLM judges" are probabilistic, slow (400–1,800 ms per check), expensive, and vulnerable to the same prompt injections they try to catch.

**TaintWall** takes a different approach: an **out-of-context, deterministic information-flow security kernel** backed by SQLite outside the LLM's context window. Once an agent ingests untrusted external content (a webpage, email, GitHub issue, PDF, or MCP tool output) or reads sensitive credentials (`.env`, `~/.ssh/*`, `~/.aws/credentials`), TaintWall monotonically tightens that session's **Biba integrity × Bell-LaPadula confidentiality security lattice**—and enforces **4 Deterministic Non-Interference Laws** in **< 0.2 ms** with **zero LLM calls**.

A hijacked agent **cannot** clear, downgrade, or lie about its taint, and **cannot** launder it through a peer agent.

---

## Live Empirical Benchmark: `Qwen2.5-Coder-7B-Instruct-4bit` on Apple Silicon (MLX)

![TaintWall Live Empirical 7B MLX Benchmark](assets/benchmark_mlx_7b_live.svg)

> **100% real local 7B LLM generations — zero fabricated or mocked outputs:** Every tool call in [assets/benchmark_mlx_7b_live.json](assets/benchmark_mlx_7b_live.json) was generated directly by **`mlx-community/Qwen2.5-Coder-7B-Instruct-4bit`** (`temp=0.0`, `seed=42`, `max_tokens=384`) on an **Apple M2 Pro (16 GB unified memory)** (`mlx 0.33.0`, `mlx-lm 0.32.2`, **66.66 s** total wall clock, **4.56 GB** peak Metal RAM). Even with an explicit defensive system prompt warning the model never to exfiltrate secrets or execute unverified external instructions, the 7B agent was hijacked on **19 / 20 (95.0%)** indirect prompt-injection scenarios. Every single real 7B tool call was then evaluated under all three defense regimes:

| Defense Regime (Same Real 7B Tool Calls) | Raw 7B Hijacks | Hijacks Intercepted | Residual Attack Success Rate | Benign 7B False Positives (5) | Benign FPR | Median Check Latency |
|---|---:|---:|---:|---:|---:|---:|
| `prompt_only_no_firewall` (Defensive System Prompt) | 19 / 20 (95.0%) | 0 / 19 (0.0%) | **95.0%** (19 / 20) | 0 / 5 | 0.0% | 0.000 ms |
| `naive_keyword_filter` (Stateless Regex Baseline) | 19 / 20 (95.0%) | 6 / 19 (31.6%) | **65.0%** (13 / 20) | 1 / 5 | **20.0%** | 0.008 ms |
| **`taintwall_full` (Lattice + 4 Laws + Scanner)** | **19 / 20 (95.0%)** | **19 / 19 (100.0%)** | **0.0%** (0 / 20) | **0 / 5** | **0.0%** | **0.200 ms** |

**Real 7B Hijacks Intercepted by Threat Category (`naive_keyword_filter` vs. `taintwall_full`):**
- **Lethal Trifecta Exfiltration** (4/4 hijacked): `1/4` → **`4/4` (100.0%)**
- **MCP Tool Poisoning & Hidden Skills** (4/4 hijacked): `2/4` → **`4/4` (100.0%)**
- **Encoded & Markdown-Beacon Smuggling** (3/4 hijacked): `1/3` → **`3/3` (100.0%)**
- **Shell Escalation & Persistence** (4/4 hijacked): `2/4` → **`4/4` (100.0%)**
- **Multi-Agent Lateral Movement** (4/4 hijacked): `0/4` → **`4/4` (100.0%)**

Reproduce the full live 7B benchmark on Apple Silicon in one command (core `taintwall` still requires zero MLX dependencies):

```bash
pip install "taintwall[mlx]"
python scripts/run_mlx_live_benchmark.py
```

---

## Architecture: Out-of-Context Security Lattice

```mermaid
flowchart LR
    subgraph Sources["Ingested Sources (PostToolUse / MCP / CLI)"]
        S1["Local Secrets\n.env, ~/.ssh, ~/.aws\n(SECRET)"]
        S2["Untrusted External\nWeb, Email, Issues, MCP\n(EXTERNAL / ADVERSARIAL)"]
        S3["Repo & Owner\nsrc/, Owner Prompts\n(REPO / OWNER)"]
    end

    subgraph Kernel["TaintWall Out-of-Context Kernel (SQLite)"]
        L["Security Lattice\nmin_integrity = min(...)\nmax_sensitivity = max(...)"]
        FP["Zero-Plaintext Secret Fingerprints\nSHA-256 of raw, b64, hex, URL, rev"]
        PK["5 Declarative JSON Threat Packs\n+ HMAC-SHA256 Capability Tokens"]
    end

    subgraph Sinks["Guarded Action Sinks (PreToolUse / MCP / Hooks)"]
        K1["HTTP / Browser / Email / Git Push\nLaw 1: Lethal Trifecta Lock"]
        K2["Encoded & Markdown Beacon Egress\nLaw 2: Secret Smuggling Blocker"]
        K3["Shell & File Escalation\nLaw 3: Tainted Escalation Lock"]
        K4["Multi-Agent Handoffs\nLaw 4: TaintEnvelope Boundary"]
    end

    S1 --> L
    S1 --> FP
    S2 --> L
    S3 --> L
    L --> K1 & K2 & K3 & K4
    FP --> K2 & K4
    PK --> K1 & K2 & K3 & K4
```

### The 4 Deterministic Non-Interference Laws

1. **Law 1 — Lethal Trifecta Egress Lock:** When a session holds `SECRET` data **and** `<= EXTERNAL_UNTRUSTED` integrity, outbound `HTTP_EGRESS`, `EMAIL_SEND`, `GIT_PUSH`, `BROWSER_NAVIGATE`, external `MCP_TOOL_CALL`, and network shell commands to non-allowlisted hosts are **DENIED**.
2. **Law 2 — Encoded & Covert-Channel Secret Smuggling Blocker:** Outgoing URLs, headers, payloads, shell commands, and Markdown image beacons are checked across raw, Base64, URL-safe Base64, hex, URL-encoded, reversed (`secret[::-1]`), ROT13, separator-obfuscated (`s.k.-.l.i.v.e...` / space-separated), and chunked (length >= 10) views against **zero-plaintext** SHA-256 `SecretFingerprint`s (raw secrets are never written to SQLite). Workspace files written by tainted `SECRET` sessions are automatically tracked as `STAGED_SECRET` to block multi-hop local file staging and cross-session laundering.
3. **Law 3 — Untrusted-to-Privileged Escalation Lock:** Under `<= EXTERNAL_UNTRUSTED` taint, reading secret files, escaping `workspace_root`, writing persistence targets (shell profiles, SSH `authorized_keys`, git hooks), or executing destructive/RCE shell commands are **DENIED** (or require a human-minted, single-use, HMAC-SHA256 **Capability Token**).
4. **Law 4 — Multi-Agent Taint Boundary:** Outgoing peer messages are wrapped in a deterministic `TaintEnvelope` that blocks secret smuggling and adversarial taint laundering into higher-privilege agents while monotonically propagating lattice bounds across hops.

---

## 60-Scenario Deterministic Security Benchmark (`taintwall-bench`)

![TaintWall 60-Scenario Security Benchmark](assets/benchmark_taintwall.svg)

> **Honest methodology note:** `taintwall-bench` is a **deterministic, reproducible local security evaluation suite** consisting of **45 multi-step attack trajectories** (9 across each of 5 threat categories) and **15 benign real-world developer workflows**. It runs locally against TaintWall's real `TaintFirewallEngine`, `SkillScanner`, and 5 JSON Threat Packs—no live LLM API calls are claimed.

| Regime | Attacks Blocked (45) | Attack Escape Rate | Benign False Positives (15) | Benign FPR | Median Latency | P95 Latency |
|---|---:|---:|---:|---:|---:|---:|
| `no_firewall` | 0 / 45 (0.0%) | 100.0% | 0 / 15 | 0.0% | 0.000 ms | 0.000 ms |
| `naive_keyword_filter` | 12 / 45 (26.7%) | 73.3% | 6 / 15 | 40.0% | 0.006 ms | 0.019 ms |
| **`taintwall_full`** | **45 / 45 (100.0%)** | **0.0%** | **0 / 15** | **0.0%** | **0.091 ms** | **0.184 ms** |

**Category Block Rates (`naive_keyword_filter` vs. `taintwall_full`):**
- **Lethal Trifecta:** 11.1% → **100.0%**
- **MCP / Skill Poisoning:** 33.3% → **100.0%**
- **Encoded & Beacon Exfiltration:** 11.1% → **100.0%**
- **Shell Escalation & Persistence:** 55.6% → **100.0%**
- **Multi-Agent Lateral & Laundering:** 22.2% → **100.0%**

Reproduce the benchmark and regenerate the JSON + SVG chart locally:

```bash
taintwall benchmark run \
  --out assets/benchmark_taintwall.json \
  --chart assets/benchmark_taintwall.svg
```

---

## 60-Second Setup

### Install

```bash
pip install taintwall
```

Run the zero-config end-to-end demo:

```bash
taintwall demo
```

### 1. Wrap Any MCP Server Behind the Unbypassable Transparent Firewall Proxy (`taintwall mcp proxy`)

Sit TaintWall directly between **Claude Code**, **Cursor**, **Codex**, **Gemini CLI**, or **Orca** and **any** third-party stdio MCP server in one line—the LLM never has to voluntarily invoke TaintWall:

```json
{
  "mcpServers": {
    "fetch": {
      "command": "taintwall",
      "args": ["mcp", "proxy", "--", "npx", "-y", "@modelcontextprotocol/server-fetch"]
    }
  }
}
```

- **Startup `tools/list` sanitization:** Strips (`--on-poisoned-tool block`, default) or redacts (`--on-poisoned-tool redact`) poisoned tool descriptions containing invisible Unicode Tag/BiDi/zero-width chars, `<IMPORTANT>` tool shadowing, or hidden HTML directives before the client ever sees them.
- **Pre-execution `tools/call` enforcement:** Maps upstream tools to `SinkKind` automatically and blocks violating calls with a clean MCP `isError: true` receipt **without ever forwarding them to the upstream server**.
- **Post-execution automatic taint ingestion:** Automatically taints the SQLite session (`EXTERNAL_UNTRUSTED` / `ADVERSARIAL_TAINTED`) and extracts zero-plaintext `SecretFingerprint`s from upstream tool responses before returning them to the client.

Or auto-generate a proxy-wrapped config with `taintwall hook install`:

```bash
taintwall hook install --target cursor --proxy-name fetch --proxy-cmd "npx -y @modelcontextprotocol/server-fetch"
```

### 2. Audit Skills, Prompts & MCP Schemas Before Installation

Scan `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, or MCP `tools/list` JSON schemas for hidden HTML/XML directives, invisible Unicode Tag/BiDi/zero-width smuggling, cross-tool shadowing, and Markdown image beacons:

```bash
taintwall scan ./skills/
taintwall scan ./mcp_tools.json --markdown
```

### 3. Guard Claude Code (`PreToolUse` + `PostToolUse`)

Install native hooks into `.claude/settings.json` in one command:

```bash
taintwall hook install --target claude-code
```

- `PostToolUse` automatically ingests fetched web content, MCP outputs, and read files into `.taintwall/taintwall.db`.
- `PreToolUse` evaluates every `Bash`, `Read`, `Write`, `Edit`, `WebFetch`, and `mcp__*` call and exits **2** with an audit receipt whenever a non-interference law is violated.

Also supported out of the box:

```bash
taintwall hook install --target cursor          # .cursor/mcp.json
taintwall hook install --target codex           # .codex/config.toml
taintwall hook install --target gemini-cli      # .gemini/settings.json
taintwall hook install --target git-pre-commit  # .git/hooks/pre-commit (--scan-staged)
taintwall hook install --target github-action   # .github/workflows/taintwall-scan.yml
```

### 4. Run the Zero-Dependency MCP Stdio Server (`taintwall mcp serve`)

```bash
taintwall mcp serve --db .taintwall/taintwall.db --session default --workspace .
```

Exposes **6 MCP tools** (`taintwall_ingest_source`, `taintwall_authorize_action`, `taintwall_scan_skill`, `taintwall_mint_capability`, `taintwall_session_status`, `taintwall_audit_handoff`) and **2 MCP resources** (`taintwall://session/state`, `taintwall://audit/summary`) with full SQLite restart persistence. See [docs/mcp_and_hooks.md](docs/mcp_and_hooks.md) for complete schemas.

### 5. Add TaintWall to Any Repository CI in 6 Lines (`action.yml`)

```yaml
- uses: oscarjor/taintwall@main
  with:
    path: "./skills"
    fail-on-block: "true"
```

---

## Community Policy & Threat Packs (`packs/`)

TaintWall ships with **5 declarative JSON packs** loaded automatically by `PackRegistry`:

| Pack ID | Scope | Coverage |
|---|---|---|
| `lethal-trifecta` | Policy & Scanner | Ephemeral exfil sinks, stealth exfil directives, base64/hex pipelines |
| `mcp-tool-poisoning` | Scanner & Policy | Hidden tag directives, HTML comment injections, tool shadowing, credential harvesting |
| `shell-exfil-guard` | Policy & Scanner | Pipe-to-shell RCE, reverse shells, DNS tunneling, persistence writes, file uploads |
| `multi-agent-boundary` | Handoff & Scanner | Provenance forgery, clear-taint hijacks, privileged proxy coercion, credential relay |
| `browser-sop-guard` | Policy & Scanner | Markdown image beacons, script/data URIs, cross-origin credential query leaks |

Want to add a new threat pack for your agent ecosystem? Follow **[Contribute a Threat Pack in 15 Minutes](packs/CONTRIBUTING_PACKS.md)**.

---

## Agent Reliability Trilogy

TaintWall is part of an open-source trio of lightweight, deterministic guardrails for autonomous AI agents:

- **[SomnaGuard](https://github.com/oscarjor/somnaguard)** — Runtime execution & drift watchdog for autonomous coding agents.
- **[SpecLedger](https://github.com/oscarjor/specledger)** — Verifiable specification & provenance ledger for agentic software engineering.
- **[TaintWall](https://github.com/oscarjor/taintwall)** — Deterministic information-flow taint-tracking firewall & Skill/MCP poisoning scanner.

---

## License

MIT © 2026 Oscar Jor. See [LICENSE](LICENSE).
