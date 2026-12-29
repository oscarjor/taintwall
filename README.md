# TaintWall

**Deterministic Information-Flow Firewall & Skill/MCP Scanner for AI Agents — Stop the Lethal Trifecta without an LLM judge.**

[![CI](https://github.com/oscarjor/taintwall/actions/workflows/ci.yml/badge.svg)](https://github.com/oscarjor/taintwall/actions/workflows/ci.yml)
[![Interactive Playground](https://img.shields.io/badge/Interactive%20Playground-Try%20Live-10b981?style=flat&logo=googlechrome&logoColor=white)](https://oscarjor.github.io/taintwall/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Core Dependencies](https://img.shields.io/badge/deps-pydantic%20%2B%20stdlib-emerald.svg)](pyproject.toml)

> **Try TaintWall live in your browser (zero install):** [**Interactive Browser Playground → https://oscarjor.github.io/taintwall/**](https://oscarjor.github.io/taintwall/)

![TaintWall v0.4.0 Animated Terminal Demo — Agent Security Scorecard, Transparent MCP Proxy & Anti-Rug-Pull Pinning](assets/taintwall_demo.svg)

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

### Zero-Friction Install & Instant Local Audit

Run a read-only **Agent Security Scorecard (`A+`–`F`)** across your workspace and local AI agent configs with zero setup:

```bash
# Instant run with uvx (no global install needed)
uvx taintwall audit

# Or install via pip (PyPI or directly from GitHub)
pip install taintwall
# pip install git+https://github.com/oscarjor/taintwall.git
```

Run the zero-config end-to-end demo:

```bash
taintwall demo
```

### 1. One-Command Local Agent Security Audit & Scorecard (`taintwall audit`)

`taintwall audit` performs a **strictly read-only** audit of workspace & home agent manifests (`.mcp.json`, `.cursor/mcp.json`, `.claude/settings.json`, `~/.claude.json`, `~/.codex/config.toml`, `~/.gemini/settings.json`) and skill/instruction files (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`)—never reading `.env`, `~/.ssh/*`, or secret files:

```bash
taintwall audit                                  # Terminal Agent Security Scorecard (A+..F)
taintwall audit --no-home --format markdown      # Workspace-only Markdown summary for PRs/Slack
taintwall audit --format sarif -o taintwall.sarif --fail-on high
```

- Detects **poisoned skills & hidden instructions** via `SkillScanner`.
- Flags **unwrapped MCP servers** not routed through `taintwall mcp proxy` (`high` for GitHub/DB/fetch/shell/browser/filesystem servers, `medium` for local tools) with exact copy-paste remediation commands.
- Flags **hardcoded credentials** inside MCP `env` maps while **never printing secret values** (masked metadata only).
- Computes a deterministic **Security Score (0–100)** and **Grade (`A+`–`F`)** with `--fail-on critical|high|medium|low|none`.

### 2. Wrap Any MCP Server Behind the Unbypassable Transparent Firewall Proxy + Anti-Rug-Pull SHA-256 Pinning (`taintwall mcp proxy`)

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
- **Anti MCP Rug-Pull SHA-256 Schema Pinning:** Automatically pins the canonical SHA-256 digest of every clean upstream tool (`name`, `description`, `inputSchema`) in SQLite (`tool_schema_pins`). If an upstream server silently mutates a tool's description or schema mid-session or across restarts, TaintWall logs a **`RUG_PULL_DETECTED`** audit event, strips/quarantines the mutated tool from `tools/list`, and **hard-blocks any `tools/call`** to it (unless `--allow-schema-drift` is explicitly set):
  ```bash
  taintwall mcp pins                                 # List pinned MCP tool schemas
  taintwall mcp unpin <server_id> --tool <tool_name> # Re-trust after human review of an upgrade
  ```
- **Pre-execution `tools/call` enforcement:** Maps upstream tools to `SinkKind` automatically and blocks violating calls with a clean MCP `isError: true` receipt **without ever forwarding them to the upstream server**.
- **Post-execution automatic taint ingestion:** Automatically taints the SQLite session (`EXTERNAL_UNTRUSTED` / `ADVERSARIAL_TAINTED`) and extracts zero-plaintext `SecretFingerprint`s from upstream tool responses before returning them to the client.

Or auto-generate a proxy-wrapped config with `taintwall hook install`:

```bash
taintwall hook install --target cursor --proxy-name fetch --proxy-cmd "npx -y @modelcontextprotocol/server-fetch"
```

### 3. Audit Skills, Prompts & MCP Schemas + SARIF 2.1.0 Export

Scan `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, or MCP `tools/list` JSON schemas for hidden HTML/XML directives, invisible Unicode Tag/BiDi/zero-width smuggling, cross-tool shadowing, and Markdown image beacons:

```bash
taintwall scan ./skills/
taintwall scan ./mcp_tools.json --markdown
taintwall scan ./skills/ --format sarif -o taintwall.sarif
```

### 4. Guard Claude Code (`PreToolUse` + `PostToolUse`)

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

### 5. Run the Zero-Dependency MCP Stdio Server (`taintwall mcp serve`)

```bash
taintwall mcp serve --db .taintwall/taintwall.db --session default --workspace .
```

Exposes **6 MCP tools** (`taintwall_ingest_source`, `taintwall_authorize_action`, `taintwall_scan_skill`, `taintwall_mint_capability`, `taintwall_session_status`, `taintwall_audit_handoff`) and **2 MCP resources** (`taintwall://session/state`, `taintwall://audit/summary`) with full SQLite restart persistence. See [docs/mcp_and_hooks.md](docs/mcp_and_hooks.md) for complete schemas.

### 6. Add TaintWall + SARIF Code Scanning to Any Repository CI (`action.yml`)

```yaml
- uses: oscarjor/taintwall@main
  with:
    path: "./skills"
    fail-on-block: "true"
    sarif-file: "taintwall.sarif"

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: "taintwall.sarif"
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
