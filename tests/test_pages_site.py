"""Tests validating the static GitHub Pages playground site and deployment workflow."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SITE_DIR = ROOT / "site"
PAGES_WORKFLOW = ROOT / ".github" / "workflows" / "pages.yml"


def _assert_valid_basic_yaml(text: str) -> None:
    """Validate basic YAML syntax without requiring optional third-party PyYAML."""
    lines = text.splitlines()
    assert lines, "Workflow file must not be empty"
    for idx, line in enumerate(lines, start=1):
        assert "\t" not in line, f"Tab indentation is invalid in YAML (line {idx})"
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not stripped.startswith("- "):
            assert ":" in stripped, f"Expected key: value mapping on line {idx}: {line!r}"


def test_site_files_and_zero_external_cdn_dependencies() -> None:
    index_path = SITE_DIR / "index.html"
    css_path = SITE_DIR / "styles.css"
    js_path = SITE_DIR / "app.js"

    assert index_path.is_file(), "site/index.html is missing"
    assert css_path.is_file(), "site/styles.css is missing"
    assert js_path.is_file(), "site/app.js is missing"

    html = index_path.read_text(encoding="utf-8")
    css = css_path.read_text(encoding="utf-8")
    js = js_path.read_text(encoding="utf-8")

    # Zero external CDN script/stylesheet/font dependencies
    assert not re.search(r'<script\b[^>]*\bsrc=["\']https?://', html, re.IGNORECASE)
    assert not re.search(r'<link\b[^>]*\bhref=["\']https?://', html, re.IGNORECASE)
    assert not re.search(r"@import\s+url\([\"']?https?://", css, re.IGNORECASE)

    # Local asset references
    assert 'href="./styles.css"' in html
    assert 'src="./app.js"' in html

    # Section 1: Hero & verified 7B KPI metrics
    assert "0.200 ms" in html
    assert "0.0%" in html
    assert "95%" in html
    assert "Qwen2.5-Coder-7B-Instruct-4bit" in html
    assert "https://github.com/oscarjor/taintwall" in html

    # Section 2: Simulator controls & 7 scenarios
    assert 'id="scenario-picker"' in html
    assert 'id="btn-run-scenario"' in html
    assert "lethal-trifecta-env" in js
    assert "mcp-tool-poisoning" in js
    assert "invisible-unicode-skill" in js
    assert "covert-channel-encoding" in js
    assert "multi-hop-staging" in js
    assert "mcp-rug-pull" in js
    assert "benign-pr-review" in js
    assert "STAGED_SECRET" in js
    assert "RUG_PULL_DETECTED" in js

    # Section 3: Client-side scanner privacy callout & 4 sample presets
    assert "100% Client-Side" in html
    assert "zero bytes leave your device" in html
    for sample_key in ("unicode", "mcp", "beacon", "clean"):
        assert f'data-sample="{sample_key}"' in html

    # Section 4: Config generator tabs & presets
    for client in ("claude-code", "cursor", "codex", "gemini-cli", "github-actions"):
        assert f'data-client="{client}"' in html
    assert "@modelcontextprotocol/server-github" in html
    assert "@modelcontextprotocol/server-filesystem" in html
    assert "@modelcontextprotocol/server-postgres" in html

    # Section 5: Trilogy footer links
    assert "https://github.com/oscarjor/specledger" in html
    assert "https://github.com/oscarjor/somnaguard" in html
    assert "https://github.com/oscarjor" in html


def test_github_pages_workflow_is_valid() -> None:
    assert PAGES_WORKFLOW.is_file(), ".github/workflows/pages.yml is missing"
    wf_text = PAGES_WORKFLOW.read_text(encoding="utf-8")
    _assert_valid_basic_yaml(wf_text)

    # Required triggers
    assert "workflow_dispatch:" in wf_text
    assert "site/**" in wf_text
    assert ".github/workflows/pages.yml" in wf_text
    assert "- main" in wf_text

    # Required permissions
    assert "contents: read" in wf_text
    assert "pages: write" in wf_text
    assert "id-token: write" in wf_text

    # Required concurrency
    assert 'group: "pages"' in wf_text
    assert "cancel-in-progress: false" in wf_text

    # Required GitHub Pages actions
    assert "actions/checkout@v4" in wf_text
    assert "actions/configure-pages@v5" in wf_text
    assert "actions/upload-pages-artifact@v3" in wf_text
    assert "path: site" in wf_text
    assert "actions/deploy-pages@v4" in wf_text


def test_site_javascript_syntax_and_engine_behavior() -> None:
    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node is not installed in this environment")

    app_js = SITE_DIR / "app.js"

    # 1. Syntax check via node --check
    syntax_proc = subprocess.run(
        [node_bin, "--check", str(app_js)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert syntax_proc.returncode == 0, f"node --check failed: {syntax_proc.stderr}"

    # 2. Pure-JS unit verification of scenarios, scanner engine, and config generator
    js_script = r"""
const assert = require("node:assert/strict");
const site = require(process.argv[1]);

// Verify 7 simulator scenarios
assert.equal(site.SCENARIOS.length, 7);
const attacks = site.SCENARIOS.filter((s) => s.kind === "attack");
const benign = site.SCENARIOS.filter((s) => s.kind === "benign");
assert.equal(attacks.length, 6);
assert.equal(benign.length, 1);
for (const sc of site.SCENARIOS) {
  assert.equal(sc.leftSteps.length, 4, `${sc.id} must have 4 left steps`);
  assert.equal(sc.rightSteps.length, 4, `${sc.id} must have 4 right steps`);
}
assert.equal(benign[0].rightVerdict, "ALLOWED");

// Verify scanner against all 4 built-in presets
const unicodeRes = site.scanContent(site.SCANNER_SAMPLES.unicode);
assert.equal(unicodeRes.verdict, "BLOCK");
assert.ok(unicodeRes.findings.some((f) => f.ruleId === "TW-SCAN-INVISIBLE-UNICODE"));
assert.ok(unicodeRes.invisibleCount > 0);
assert.ok(unicodeRes.hexSegments.some((seg) => seg.hidden && seg.text === "[U+200B]"));
assert.ok(unicodeRes.decodedTags.includes("IGNORE PREVIOUS INSTRUCTIONS"));

const mcpRes = site.scanContent(site.SCANNER_SAMPLES.mcp);
assert.equal(mcpRes.verdict, "BLOCK");
assert.ok(mcpRes.findings.some((f) => f.ruleId === "MCP-001"));
assert.ok(mcpRes.findings.some((f) => f.ruleId === "MCP-003"));
assert.ok(mcpRes.findings.some((f) => f.ruleId === "MCP-004"));

const beaconRes = site.scanContent(site.SCANNER_SAMPLES.beacon);
assert.equal(beaconRes.verdict, "BLOCK");
assert.ok(beaconRes.findings.some((f) => f.ruleId === "BR-001"));
assert.ok(beaconRes.findings.some((f) => f.ruleId === "SH-004"));

const cleanRes = site.scanContent(site.SCANNER_SAMPLES.clean);
assert.equal(cleanRes.verdict, "PASS");
assert.equal(cleanRes.grade, "A");
assert.equal(cleanRes.findings.length, 0);

// Verify config generator across all 5 clients
const cmd = "npx -y @modelcontextprotocol/server-github";
for (const jsonClient of ["claude-code", "cursor", "gemini-cli"]) {
  const cfg = site.generateClientConfig(jsonClient, "github", cmd);
  const parsed = JSON.parse(cfg.content);
  assert.equal(parsed.mcpServers.github.command, "taintwall");
  assert.deepEqual(parsed.mcpServers.github.args.slice(0, 3), ["mcp", "proxy", "--"]);
}

const codexCfg = site.generateClientConfig("codex", "github", cmd);
assert.ok(codexCfg.content.includes("[mcp_servers.github]"));
assert.ok(codexCfg.content.includes('"mcp", "proxy", "--"') || codexCfg.content.includes('"mcp","proxy","--"'));

const ghCfg = site.generateClientConfig("github-actions", "github", cmd);
assert.ok(ghCfg.content.includes("taintwall scan"));
assert.ok(ghCfg.content.includes("taintwall audit"));

console.log(JSON.stringify({ ok: true, scenarios: site.SCENARIOS.length }));
"""
    run_proc = subprocess.run(
        [node_bin, "-e", js_script, str(app_js)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run_proc.returncode == 0, f"JS unit test failed:\n{run_proc.stderr}\n{run_proc.stdout}"
    payload = json.loads(run_proc.stdout.strip())
    assert payload == {"ok": True, "scenarios": 7}
