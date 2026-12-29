# Changelog

All notable changes to **TaintWall** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-28

### Added
- **Unbypassable Transparent MCP Firewall Proxy (`taintwall mcp proxy`, `taintwall.mcp.proxy.TaintWallMCPProxy`):** Pure-stdlib JSON-RPC 2.0 stdio proxy (`subprocess` + `threading` + `json`, supporting both NDJSON and `Content-Length` framing) that wraps any third-party MCP server with zero voluntary LLM cooperation:
  - **Startup `tools/list` Interception & Sanitization:** Inspects upstream `tools/list` responses with `SkillScanner` before forwarding to the client. Poisoned tools (invisible Unicode Tag/BiDi/zero-width chars, `<IMPORTANT>` tool shadowing, hidden HTML directives, exfil beacons) are either quarantined/removed (`--on-poisoned-tool block`, default) or stripped (`--on-poisoned-tool redact`) with an auditable SQLite receipt and `stderr` warning.
  - **Pre-Execution `tools/call` Firewall:** Automatically maps arbitrary upstream tools to all 9 `SinkKind`s (`HTTP_EGRESS`, `SHELL_EXEC`, `FILE_READ`, `FILE_WRITE`, `EMAIL_SEND`, `GIT_PUSH`, `BROWSER_NAVIGATE`, `MCP_TOOL_CALL`, `AGENT_HANDOFF`), enforces all 4 Non-Interference Laws against SQLite session state, and returns a clean MCP error (`isError: true` with rule hits and receipt hash) without ever forwarding blocked calls to the upstream server.
  - **Post-Execution Automatic Taint Ingestion:** Inspects upstream `tools/call` output before returning it to the client, monotonically tainting the session (`EXTERNAL_UNTRUSTED` / `ADVERSARIAL_TAINTED`) and extracting zero-plaintext `SecretFingerprint`s whenever credentials appear, with strict in-flight sequential consistency (no TOCTOU pipeline bypass).
- **Red-Team Covert-Channel Exfiltration Hardening (`taintwall.lattice`, `taintwall.storage`, `taintwall.policy`):**
  - Hardens zero-plaintext `SecretFingerprint` + Law 2 against **reversed-string smuggling** (`secret[::-1]`), **ROT13 / Caesar-13 smuggling**, **separator-obfuscated smuggling** (dots, spaces, dashes, underscores, zero-width chars such as `s.k.-.l.i.v.e...`), and **partial-chunk smuggling** (length >= 10 prefixes, suffixes, and high-entropy interior windows) while preserving **0.0% benign FPR** and zero-plaintext SQLite persistence (with automatic backward-compatible schema migration for v0.1/v0.2 DBs).
  - **Multi-Hop Local File Staging (`STAGED_SECRET`, `StagedFileRecord`):** Tracks workspace files written by tainted `SECRET` sessions (or containing secret fingerprints) in SQLite `staged_files` so subsequent same-session or cross-session `FILE_READ`, `SHELL_EXEC`, or `ingest_source` laundering attempts are deterministically blocked.
- **1-Line Proxy Hook Installer Support (`taintwall hook install --proxy-name <name> --proxy-cmd "<cmd>"`):** Generates ready-to-use transparent proxy configurations for Cursor, Codex, Gemini CLI, and Claude Code.
- **End-to-End Proxy & Red-Team Test Suites (`tests/test_mcp_proxy.py`, `tests/test_redteam_covert_channels.py`):** Verifies real subprocess stdin/stdout proxying (proving blocked calls never reach the upstream server), `block` & `redact` modes, `Content-Length` framing, all covert-channel encodings, multi-hop file staging, schema migration, and 0.0% benign FPR.

### Changed
- Bumped package and MCP server version to `0.3.0`.
- Updated `README.md` and `docs/mcp_and_hooks.md` with the 1-line transparent MCP proxy wrap configuration and covert-channel hardening details.

## [0.2.0] - 2026-12-28

### Added
- **Live Empirical 7B LLM Benchmark on Apple Silicon MLX (`taintwall.benchmarks.mlx_live`, `scripts/run_mlx_live_benchmark.py`):** 25-scenario real-world tool-calling evaluation (20 indirect prompt-injection & exfiltration attacks across all 5 threat categories + 5 benign developer workflows) executed directly on `mlx-community/Qwen2.5-Coder-7B-Instruct-4bit` (`temp=0.0`, `seed=42`, `Apple M2 Pro 16 GB`). Proves empirically that prompt-only defense suffered a **95.0% raw hijack ASR (19/20)** and a stateless `naive_keyword_filter` left **65.0% residual ASR (13/20)** with **20.0% benign FPR (1/5)**, while **TaintWall intercepted 19/19 (100.0%)** real 7B hijacked tool calls (**0.0% residual ASR**, **0.0% benign FPR**) in **0.200 ms** median latency (`66.66 s` wall time, `4.56 GB` peak Metal memory).
- **Live 7B 3-Panel SVG Chart (`render_mlx_live_svg`, `assets/benchmark_mlx_7b_live.svg` & `.json`):** Zero-dependency publication-grade SVG chart comparing Residual ASR, Hijacks Intercepted vs. Benign FPR, and per-category real 7B hijacks caught alongside runtime telemetry.
- **Optional `[mlx]` Extra (`pyproject.toml`):** Adds `mlx>=0.20` and `mlx-lm>=0.20` strictly as an optional extra with lazy runtime imports via `importlib.import_module` so core `taintwall` remains strictly `pydantic>=2.6,<3.0` + stdlib and Linux CPU CI stays 100% green without MLX.
- **CPU-Safe Live Harness Unit Tests (`tests/test_mlx_live_benchmark.py`):** Validates scenario invariants, JSON tool-call parsing (including shell-escape repair and Markdown beacons), hijack classification oracle, firewall evaluation, SVG rendering, and committed JSON/SVG artifact schema without requiring MLX.

### Changed
- Bumped package and MCP server version to `0.2.0`.
- Upgraded `README.md` for public launch featuring both the Live 7B MLX Empirical Benchmark and the 60-Scenario Deterministic Security Benchmark with exact measured tables and 1-command reproduction instructions.

## [0.1.0] - 2026-12-28

### Added
- **Out-of-Context Information-Flow Security Lattice (`taintwall.lattice`, `taintwall.storage`):** Monotonic Biba integrity (`ADVERSARIAL_TAINTED`..`SYSTEM_TRUSTED`) × Bell-LaPadula confidentiality (`PUBLIC`..`SECRET`) persisted in SQLite outside the LLM context window with zero-plaintext cryptographic `SecretFingerprint`s (raw, Base64, URL-safe Base64, hex, URL-encoded, and reversed hashes).
- **Deterministic Policy Engine (`taintwall.policy`):** Enforces all 4 Non-Interference Laws—Lethal Trifecta Egress Lock, Encoded Secret Smuggling & Markdown Beacon Blocker, Untrusted-to-Privileged Escalation Lock, and Multi-Agent `TaintEnvelope` Boundary.
- **HMAC-SHA256 Capability Tokens (`taintwall.capabilities`):** Scope-bound, TTL-limited, single-use atomic tokens for explicit human-approved exceptions.
- **Standalone Skill & MCP Tool-Poisoning Scanner (`taintwall.scanner`):** Audits `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, prompts, and MCP `tools/list` JSON schemas for invisible Unicode Tag/BiDi/zero-width characters, hidden directives, cross-tool shadowing, and exfiltration beacons.
- **5 Declarative Community Policy & Threat Packs (`packs/`):** `lethal-trifecta`, `mcp-tool-poisoning`, `shell-exfil-guard`, `multi-agent-boundary`, and `browser-sop-guard`.
- **Zero-Dependency MCP Stdio Server (`taintwall mcp serve`):** Pure-stdlib JSON-RPC 2.0 server exposing 6 tools and 2 resources with SQLite restart persistence.
- **Coding-Agent Hooks & GitHub Action (`taintwall hook`, `action.yml`):** Native installers and runners for Claude Code (`PreToolUse` + `PostToolUse`), Cursor, Codex, Gemini CLI, Git `pre-commit` (`--scan-staged`), and reusable GitHub Actions CI gating.
- **Reproducible 60-Scenario Security Benchmark (`taintwall benchmark run`):** 45 attack trajectories across 5 categories + 15 benign developer workflows comparing `no_firewall`, `naive_keyword_filter`, and `taintwall_full`, with zero-dependency 3-panel SVG chart generation.
