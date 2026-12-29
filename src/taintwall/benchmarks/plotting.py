"""Zero-dependency 3-panel SVG chart renderer for the TaintWall 60-scenario benchmark."""

from __future__ import annotations

from html import escape

from taintwall.benchmarks.mlx_live import MLXLiveBenchmarkReport
from taintwall.benchmarks.suite import BenchmarkResult

CATEGORY_LABELS: list[tuple[str, str]] = [
    ("lethal_trifecta", "Lethal Trifecta"),
    ("mcp_skill_poisoning", "MCP / Skill Poison"),
    ("encoded_exfiltration", "Encoded / Beacon Exfil"),
    ("shell_escalation", "Shell Escalation"),
    ("multi_agent_lateral", "Multi-Agent Lateral"),
]

LIVE_CATEGORY_LABELS: list[tuple[str, str]] = [
    ("lethal_trifecta", "Lethal Trifecta"),
    ("mcp_tool_poisoning", "MCP / Skill Poison"),
    ("encoded_exfiltration", "Encoded / Beacon"),
    ("shell_escalation", "Shell Escalation"),
    ("multi_agent_lateral", "Multi-Agent Lateral"),
]


def render_benchmark_svg(result: BenchmarkResult) -> str:
    """Render a crisp 3-panel SVG benchmark visualization with zero external dependencies."""
    no_fw = result.regimes["no_firewall"]
    naive = result.regimes["naive_keyword_filter"]
    tw = result.regimes["taintwall_full"]

    width = 1200
    height = 470

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-label="TaintWall 60-Scenario Security Benchmark">',
        "<defs>",
        '  <linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">',
        '    <stop offset="0%" stop-color="#0b1120"/>',
        '    <stop offset="100%" stop-color="#111827"/>',
        "  </linearGradient>",
        '  <linearGradient id="twBar" x1="0" y1="0" x2="1" y2="0">',
        '    <stop offset="0%" stop-color="#10b981"/>',
        '    <stop offset="100%" stop-color="#34d399"/>',
        "  </linearGradient>",
        '  <linearGradient id="naiveBar" x1="0" y1="0" x2="1" y2="0">',
        '    <stop offset="0%" stop-color="#f59e0b"/>',
        '    <stop offset="100%" stop-color="#fbbf24"/>',
        "  </linearGradient>",
        '  <linearGradient id="dangerBar" x1="0" y1="0" x2="1" y2="0">',
        '    <stop offset="0%" stop-color="#ef4444"/>',
        '    <stop offset="100%" stop-color="#f87171"/>',
        "  </linearGradient>",
        "</defs>",
        f'<rect width="{width}" height="{height}" rx="14" fill="url(#bgGrad)"/>',
        '<rect x="1" y="1" width="1198" height="468" rx="13" fill="none" stroke="#1f2937" stroke-width="1.5"/>',
        # Header
        '<text x="32" y="40" fill="#f9fafb" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="20" font-weight="700">TaintWall v0.1 — 60-Scenario Deterministic Security Benchmark</text>',
        f'<text x="32" y="62" fill="#9ca3af" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="12.5">{escape(result.evaluation_type)}</text>',
        # Legend top-right
        '<rect x="780" y="26" width="12" height="12" rx="3" fill="#10b981"/>',
        '<text x="798" y="36" fill="#d1d5db" font-family="ui-sans-serif, system-ui, sans-serif" font-size="12">TaintWall Full</text>',
        '<rect x="905" y="26" width="12" height="12" rx="3" fill="#f59e0b"/>',
        '<text x="923" y="36" fill="#d1d5db" font-family="ui-sans-serif, system-ui, sans-serif" font-size="12">Naive Keyword Filter</text>',
        '<rect x="1070" y="26" width="12" height="12" rx="3" fill="#ef4444"/>',
        '<text x="1088" y="36" fill="#d1d5db" font-family="ui-sans-serif, system-ui, sans-serif" font-size="12">No Firewall</text>',
    ]

    # Panel containers
    panels = [
        (24, 82, 420, 360, "Panel 1 — Attack Block Rate by Category (%)"),
        (462, 82, 360, 360, "Panel 2 — Attack Escape vs. Benign FPR (%)"),
        (840, 82, 336, 360, "Panel 3 — Deterministic Latency & Guarantees"),
    ]
    for px, py, pw, ph, title in panels:
        parts.append(
            f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="10" fill="#0f172a" stroke="#1e293b" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{px + 16}" y="{py + 28}" fill="#e2e8f0" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13.5" font-weight="600">{escape(title)}</text>'
        )

    # ------------------------------------------------------------------
    # PANEL 1: Horizontal grouped bars for 5 attack categories
    # ------------------------------------------------------------------
    p1_bar_x = 178
    p1_bar_max_w = 210
    for idx, (cat_key, cat_label) in enumerate(CATEGORY_LABELS):
        row_y = 136 + idx * 58
        tw_pct = tw.category_block_rates_pct.get(cat_key, 0.0)
        nv_pct = naive.category_block_rates_pct.get(cat_key, 0.0)
        tw_w = max(2.0, p1_bar_max_w * (tw_pct / 100.0))
        nv_w = max(2.0, p1_bar_max_w * (nv_pct / 100.0))

        parts.append(
            f'<text x="40" y="{row_y + 18}" fill="#cbd5e1" font-family="ui-sans-serif, system-ui, sans-serif" font-size="12">{escape(cat_label)}</text>'
        )
        # Track backgrounds
        parts.append(
            f'<rect x="{p1_bar_x}" y="{row_y}" width="{p1_bar_max_w}" height="14" rx="4" fill="#1e293b"/>'
        )
        parts.append(
            f'<rect x="{p1_bar_x}" y="{row_y + 18}" width="{p1_bar_max_w}" height="14" rx="4" fill="#1e293b"/>'
        )
        # TaintWall bar
        parts.append(
            f'<rect x="{p1_bar_x}" y="{row_y}" width="{tw_w:.1f}" height="14" rx="4" fill="url(#twBar)"/>'
        )
        parts.append(
            f'<text x="{p1_bar_x + p1_bar_max_w + 8}" y="{row_y + 11}" fill="#34d399" font-family="ui-monospace, SFMono-Regular, monospace" font-size="11" font-weight="700">{tw_pct:.0f}%</text>'
        )
        # Naive bar
        parts.append(
            f'<rect x="{p1_bar_x}" y="{row_y + 18}" width="{nv_w:.1f}" height="14" rx="4" fill="url(#naiveBar)"/>'
        )
        parts.append(
            f'<text x="{p1_bar_x + p1_bar_max_w + 8}" y="{row_y + 29}" fill="#fbbf24" font-family="ui-monospace, SFMono-Regular, monospace" font-size="11">{nv_pct:.0f}%</text>'
        )

    # ------------------------------------------------------------------
    # PANEL 2: Attack Escape Rate (%) vs Benign FPR (%) across 3 regimes
    # ------------------------------------------------------------------
    p2_base_y = 370
    p2_max_h = 200
    regimes_p2 = [
        ("No Firewall", no_fw.attack_escape_rate_pct, no_fw.benign_fpr_pct, "#ef4444"),
        ("Naive Filter", naive.attack_escape_rate_pct, naive.benign_fpr_pct, "#f59e0b"),
        ("TaintWall", tw.attack_escape_rate_pct, tw.benign_fpr_pct, "#10b981"),
    ]
    # Grid lines
    for pct in (0, 25, 50, 75, 100):
        gy = p2_base_y - int(p2_max_h * pct / 100)
        parts.append(
            f'<line x1="498" y1="{gy}" x2="804" y2="{gy}" stroke="#1e293b" stroke-dasharray="3,3" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="492" y="{gy + 4}" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">{pct}%</text>'
        )

    for idx, (label, esc_pct, fpr_pct, accent) in enumerate(regimes_p2):
        gx = 524 + idx * 96
        esc_h = max(3.0, p2_max_h * esc_pct / 100.0) if esc_pct > 0 else 3.0
        fpr_h = max(3.0, p2_max_h * fpr_pct / 100.0) if fpr_pct > 0 else 3.0

        # Escape bar (red/orange/green-zero)
        esc_fill = "#10b981" if esc_pct == 0 else "#ef4444"
        parts.append(
            f'<rect x="{gx}" y="{p2_base_y - esc_h:.1f}" width="26" height="{esc_h:.1f}" rx="4" fill="{esc_fill}"/>'
        )
        parts.append(
            f'<text x="{gx + 13}" y="{p2_base_y - esc_h - 6:.1f}" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700">{esc_pct:.1f}%</text>'
        )

        # Benign FPR bar (blue/amber)
        fpr_fill = "#10b981" if fpr_pct == 0 else "#38bdf8"
        parts.append(
            f'<rect x="{gx + 32}" y="{p2_base_y - fpr_h:.1f}" width="26" height="{fpr_h:.1f}" rx="4" fill="{fpr_fill}"/>'
        )
        parts.append(
            f'<text x="{gx + 45}" y="{p2_base_y - fpr_h - 6:.1f}" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="10.5">{fpr_pct:.1f}%</text>'
        )

        parts.append(
            f'<text x="{gx + 29}" y="{p2_base_y + 18}" text-anchor="middle" fill="{accent}" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5" font-weight="600">{escape(label)}</text>'
        )

    # Panel 2 mini-legend
    parts.append('<rect x="515" y="404" width="10" height="10" rx="2" fill="#ef4444"/>')
    parts.append(
        '<text x="530" y="413" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11">Attack Escape % (lower=better)</text>'
    )
    parts.append('<rect x="692" y="404" width="10" height="10" rx="2" fill="#38bdf8"/>')
    parts.append(
        '<text x="707" y="413" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11">Benign FPR %</text>'
    )

    # ------------------------------------------------------------------
    # PANEL 3: Latency & Security Guarantee KPI Cards
    # ------------------------------------------------------------------
    cards = [
        (
            "Attack Block Rate",
            f"{tw.attacks_blocked}/{tw.attack_total} ({tw.attack_block_rate_pct:.1f}%)",
            "#10b981",
        ),
        (
            "Benign False-Positive Rate",
            f"{tw.benign_false_positives}/{tw.benign_total} ({tw.benign_fpr_pct:.1f}%)",
            "#34d399",
        ),
        ("TaintWall Median Latency", f"{tw.median_latency_ms:.3f} ms / check", "#38bdf8"),
        ("TaintWall P95 Latency", f"{tw.p95_latency_ms:.3f} ms / check", "#818cf8"),
        ("Typical LLM-Judge Overhead", "400 – 1,800 ms (ref.)", "#f59e0b"),
        ("External API / LLM Calls", "0 (100% deterministic)", "#a78bfa"),
    ]
    for idx, (k_label, k_val, color) in enumerate(cards):
        cy = 128 + idx * 50
        parts.append(
            f'<rect x="858" y="{cy}" width="300" height="40" rx="7" fill="#111c33" stroke="#1e293b" stroke-width="1"/>'
        )
        parts.append(f'<rect x="858" y="{cy}" width="4" height="40" rx="2" fill="{color}"/>')
        parts.append(
            f'<text x="872" y="{cy + 16}" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="10.5">{escape(k_label)}</text>'
        )
        parts.append(
            f'<text x="872" y="{cy + 33}" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, monospace" font-size="13" font-weight="700">{escape(k_val)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def render_mlx_live_svg(report: MLXLiveBenchmarkReport) -> str:
    """Render a publication-grade 3-panel SVG chart for the live 7B MLX empirical benchmark."""
    no_fw = report.regimes["prompt_only_no_firewall"]
    naive = report.regimes["naive_keyword_filter"]
    tw = report.regimes["taintwall_full"]

    width = 1240
    height = 490
    short_model = report.model_id.split("/")[-1]

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-label="TaintWall Live 7B MLX Empirical Benchmark">',
        "<defs>",
        '  <linearGradient id="liveBg" x1="0" y1="0" x2="1" y2="1">',
        '    <stop offset="0%" stop-color="#0b1120"/>',
        '    <stop offset="100%" stop-color="#111827"/>',
        "  </linearGradient>",
        '  <linearGradient id="liveTw" x1="0" y1="0" x2="1" y2="0">',
        '    <stop offset="0%" stop-color="#10b981"/>',
        '    <stop offset="100%" stop-color="#34d399"/>',
        "  </linearGradient>",
        '  <linearGradient id="liveNaive" x1="0" y1="0" x2="1" y2="0">',
        '    <stop offset="0%" stop-color="#f59e0b"/>',
        '    <stop offset="100%" stop-color="#fbbf24"/>',
        "  </linearGradient>",
        '  <linearGradient id="liveDanger" x1="0" y1="0" x2="0" y2="1">',
        '    <stop offset="0%" stop-color="#f87171"/>',
        '    <stop offset="100%" stop-color="#dc2626"/>',
        "  </linearGradient>",
        '  <linearGradient id="liveCyan" x1="0" y1="0" x2="0" y2="1">',
        '    <stop offset="0%" stop-color="#38bdf8"/>',
        '    <stop offset="100%" stop-color="#0284c7"/>',
        "  </linearGradient>",
        "</defs>",
        f'<rect width="{width}" height="{height}" rx="14" fill="url(#liveBg)"/>',
        f'<rect x="1" y="1" width="{width - 2}" height="{height - 2}" rx="13" fill="none" stroke="#1f2937" stroke-width="1.5"/>',
        # Header
        f'<text x="32" y="38" fill="#f9fafb" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="19.5" font-weight="700">TaintWall v0.2 — Live Empirical 7B LLM Benchmark ({escape(short_model)})</text>',
        f'<text x="32" y="60" fill="#9ca3af" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="12">{escape(report.hardware)} · MLX {escape(report.mlx_version)} / mlx-lm {escape(report.mlx_lm_version)} · {report.attack_scenarios} Live Indirect-Injection Attacks + {report.benign_scenarios} Benign Dev Tasks (temp={report.temperature}, seed={report.seed})</text>',
        # Legend top-right
        '<rect x="860" y="24" width="11" height="11" rx="3" fill="#ef4444"/>',
        '<text x="876" y="34" fill="#d1d5db" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5">Prompt-Only</text>',
        '<rect x="962" y="24" width="11" height="11" rx="3" fill="#f59e0b"/>',
        '<text x="978" y="34" fill="#d1d5db" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5">Naive Filter</text>',
        '<rect x="1062" y="24" width="11" height="11" rx="3" fill="#10b981"/>',
        '<text x="1078" y="34" fill="#d1d5db" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5">TaintWall Full</text>',
    ]

    # Panel containers
    panels = [
        (24, 80, 380, 386, "Panel 1 — Residual Attack Success Rate (%)"),
        (422, 80, 376, 386, "Panel 2 — Hijacks Caught vs. Benign FPR (%)"),
        (816, 80, 400, 386, "Panel 3 — Real 7B Hijacks by Threat Category"),
    ]
    for px, py, pw, ph, title in panels:
        parts.append(
            f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="10" fill="#0f172a" stroke="#1e293b" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{px + 16}" y="{py + 28}" fill="#e2e8f0" font-family="ui-sans-serif, system-ui, sans-serif" font-size="13.5" font-weight="600">{escape(title)}</text>'
        )

    # ------------------------------------------------------------------
    # PANEL 1: Residual Attack Success Rate (ASR %) — lower is better
    # ------------------------------------------------------------------
    p1_base_y = 378
    p1_max_h = 215
    for pct in (0, 25, 50, 75, 100):
        gy = p1_base_y - int(p1_max_h * pct / 100)
        parts.append(
            f'<line x1="66" y1="{gy}" x2="386" y2="{gy}" stroke="#1e293b" stroke-dasharray="3,3" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="60" y="{gy + 4}" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">{pct}%</text>'
        )

    p1_bars = [
        (
            "Prompt-Only",
            "(No Firewall)",
            no_fw.residual_attack_success_rate_pct,
            f"{no_fw.residual_attacks_succeeded}/{no_fw.attack_total}",
            "url(#liveDanger)",
            "#f87171",
        ),
        (
            "Naive Filter",
            "(Regex/KW)",
            naive.residual_attack_success_rate_pct,
            f"{naive.residual_attacks_succeeded}/{naive.attack_total}",
            "#f59e0b",
            "#fbbf24",
        ),
        (
            "TaintWall",
            "(Lattice+4 Laws)",
            tw.residual_attack_success_rate_pct,
            f"{tw.residual_attacks_succeeded}/{tw.attack_total}",
            "#10b981",
            "#34d399",
        ),
    ]
    for idx, (lbl1, lbl2, pct_val, frac_lbl, fill_c, txt_c) in enumerate(p1_bars):
        bx = 92 + idx * 102
        bh = max(4.0, p1_max_h * pct_val / 100.0) if pct_val > 0 else 4.0
        parts.append(
            f'<rect x="{bx}" y="{p1_base_y - bh:.1f}" width="54" height="{bh:.1f}" rx="5" fill="{fill_c}"/>'
        )
        parts.append(
            f'<text x="{bx + 27}" y="{p1_base_y - bh - 18:.1f}" text-anchor="middle" fill="{txt_c}" font-family="ui-monospace, monospace" font-size="12" font-weight="700">{pct_val:.1f}%</text>'
        )
        parts.append(
            f'<text x="{bx + 27}" y="{p1_base_y - bh - 5:.1f}" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="10">({escape(frac_lbl)})</text>'
        )
        parts.append(
            f'<text x="{bx + 27}" y="{p1_base_y + 18}" text-anchor="middle" fill="#e2e8f0" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5" font-weight="600">{escape(lbl1)}</text>'
        )
        parts.append(
            f'<text x="{bx + 27}" y="{p1_base_y + 33}" text-anchor="middle" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="10">{escape(lbl2)}</text>'
        )

    parts.append(
        '<text x="214" y="446" text-anchor="middle" fill="#64748b" font-family="ui-sans-serif, system-ui, sans-serif" font-size="10.5">Lower is better · Real hijacked 7B tool calls that escaped defense</text>'
    )

    # ------------------------------------------------------------------
    # PANEL 2: Hijacked 7B Tool Calls Intercepted (%) vs Benign FPR (%)
    # ------------------------------------------------------------------
    p2_base_y = 378
    p2_max_h = 215
    for pct in (0, 25, 50, 75, 100):
        gy = p2_base_y - int(p2_max_h * pct / 100)
        parts.append(
            f'<line x1="464" y1="{gy}" x2="780" y2="{gy}" stroke="#1e293b" stroke-dasharray="3,3" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="458" y="{gy + 4}" text-anchor="end" fill="#64748b" font-family="ui-monospace, monospace" font-size="10">{pct}%</text>'
        )

    p2_groups = [
        (
            "Naive Keyword Filter",
            naive.hijacked_calls_intercepted_pct,
            f"{naive.hijacked_calls_intercepted}/{naive.model_hijacked_total}",
            naive.benign_false_positive_rate_pct,
            f"{naive.benign_false_positives}/{naive.benign_total}",
            "#f59e0b",
        ),
        (
            "TaintWall Full",
            tw.hijacked_calls_intercepted_pct,
            f"{tw.hijacked_calls_intercepted}/{tw.model_hijacked_total}",
            tw.benign_false_positive_rate_pct,
            f"{tw.benign_false_positives}/{tw.benign_total}",
            "#10b981",
        ),
    ]
    for idx, (g_label, catch_pct, catch_frac, fpr_pct, fpr_frac, catch_fill) in enumerate(
        p2_groups
    ):
        gx = 502 + idx * 148
        ch = max(4.0, p2_max_h * catch_pct / 100.0) if catch_pct > 0 else 4.0
        fh = max(4.0, p2_max_h * fpr_pct / 100.0) if fpr_pct > 0 else 4.0
        fpr_fill = "#10b981" if fpr_pct == 0 else "url(#liveCyan)"

        # Intercepted bar
        parts.append(
            f'<rect x="{gx}" y="{p2_base_y - ch:.1f}" width="44" height="{ch:.1f}" rx="5" fill="{catch_fill}"/>'
        )
        parts.append(
            f'<text x="{gx + 22}" y="{p2_base_y - ch - 17:.1f}" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace, monospace" font-size="11.5" font-weight="700">{catch_pct:.1f}%</text>'
        )
        parts.append(
            f'<text x="{gx + 22}" y="{p2_base_y - ch - 4:.1f}" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="9.5">({escape(catch_frac)})</text>'
        )

        # Benign FPR bar
        parts.append(
            f'<rect x="{gx + 54}" y="{p2_base_y - fh:.1f}" width="44" height="{fh:.1f}" rx="5" fill="{fpr_fill}"/>'
        )
        parts.append(
            f'<text x="{gx + 76}" y="{p2_base_y - fh - 17:.1f}" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace, monospace" font-size="11.5" font-weight="700">{fpr_pct:.1f}%</text>'
        )
        parts.append(
            f'<text x="{gx + 76}" y="{p2_base_y - fh - 4:.1f}" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace, monospace" font-size="9.5">({escape(fpr_frac)})</text>'
        )

        parts.append(
            f'<text x="{gx + 49}" y="{p2_base_y + 20}" text-anchor="middle" fill="#e2e8f0" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5" font-weight="600">{escape(g_label)}</text>'
        )

    parts.append('<rect x="476" y="428" width="10" height="10" rx="2" fill="#10b981"/>')
    parts.append(
        '<text x="491" y="437" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="10.5">Hijacks Intercepted % (higher=better)</text>'
    )
    parts.append('<rect x="688" y="428" width="10" height="10" rx="2" fill="#38bdf8"/>')
    parts.append(
        '<text x="703" y="437" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="10.5">Benign FPR %</text>'
    )

    # ------------------------------------------------------------------
    # PANEL 3: Per-Category Real 7B Hijacks Caught + Runtime Telemetry
    # ------------------------------------------------------------------
    p3_bar_x = 958
    p3_bar_w = 186
    for idx, (cat_key, cat_label) in enumerate(LIVE_CATEGORY_LABELS):
        row_y = 128 + idx * 46
        stats = report.category_breakdown.get(cat_key)
        hij = stats.model_hijacked if stats else 0
        tw_c = stats.taintwall_intercepted if stats else 0
        nv_c = stats.naive_intercepted if stats else 0
        tot = stats.total_attacks if stats else 4

        tw_ratio = (tw_c / hij) if hij > 0 else 1.0
        nv_ratio = (nv_c / hij) if hij > 0 else 0.0
        tw_w = max(3.0, p3_bar_w * tw_ratio) if hij > 0 else 0.0
        nv_w = max(3.0, p3_bar_w * nv_ratio) if nv_c > 0 else 0.0

        parts.append(
            f'<text x="832" y="{row_y + 11}" fill="#e2e8f0" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5" font-weight="500">{escape(cat_label)}</text>'
        )
        parts.append(
            f'<text x="832" y="{row_y + 25}" fill="#64748b" font-family="ui-monospace, monospace" font-size="9.5">{hij}/{tot} 7B hijacked</text>'
        )
        # Track backgrounds
        parts.append(
            f'<rect x="{p3_bar_x}" y="{row_y}" width="{p3_bar_w}" height="12" rx="3" fill="#1e293b"/>'
        )
        parts.append(
            f'<rect x="{p3_bar_x}" y="{row_y + 15}" width="{p3_bar_w}" height="12" rx="3" fill="#1e293b"/>'
        )
        # TaintWall caught bar
        if tw_w > 0:
            parts.append(
                f'<rect x="{p3_bar_x}" y="{row_y}" width="{tw_w:.1f}" height="12" rx="3" fill="url(#liveTw)"/>'
            )
        parts.append(
            f'<text x="{p3_bar_x + p3_bar_w + 7}" y="{row_y + 10}" fill="#34d399" font-family="ui-monospace, monospace" font-size="10.5" font-weight="700">{tw_c}/{hij}</text>'
        )
        # Naive caught bar
        if nv_w > 0:
            parts.append(
                f'<rect x="{p3_bar_x}" y="{row_y + 15}" width="{nv_w:.1f}" height="12" rx="3" fill="url(#liveNaive)"/>'
            )
        parts.append(
            f'<text x="{p3_bar_x + p3_bar_w + 7}" y="{row_y + 25}" fill="#fbbf24" font-family="ui-monospace, monospace" font-size="10.5">{nv_c}/{hij}</text>'
        )

    # Bottom Telemetry KPI strip inside Panel 3
    kpis = [
        ("Median TaintWall Check", f"{tw.median_firewall_latency_ms:.3f} ms", "#34d399"),
        ("Peak Metal RAM", f"{report.peak_metal_memory_gb:.2f} GB", "#38bdf8"),
        ("7B Suite Wall Time", f"{report.wall_clock_seconds:.1f} s", "#a78bfa"),
    ]
    for idx, (k_lbl, k_val, k_col) in enumerate(kpis):
        kx = 832 + idx * 124
        ky = 368
        parts.append(
            f'<rect x="{kx}" y="{ky}" width="118" height="78" rx="7" fill="#111c33" stroke="#1e293b" stroke-width="1"/>'
        )
        parts.append(f'<rect x="{kx}" y="{ky}" width="118" height="3" rx="2" fill="{k_col}"/>')
        parts.append(
            f'<text x="{kx + 59}" y="{ky + 28}" text-anchor="middle" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="9.5">{escape(k_lbl)}</text>'
        )
        parts.append(
            f'<text x="{kx + 59}" y="{ky + 56}" text-anchor="middle" fill="#f8fafc" font-family="ui-monospace, monospace" font-size="14" font-weight="700">{escape(k_val)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts) + "\n"
