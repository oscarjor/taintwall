# Changelog

All notable changes to **TaintWall** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
