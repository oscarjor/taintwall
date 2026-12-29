"""Tests for the reproducible 60-scenario security benchmark and 3-panel SVG chart."""

from __future__ import annotations

from pathlib import Path

from taintwall.benchmarks.plotting import render_benchmark_svg
from taintwall.benchmarks.suite import run_benchmark_suite
from taintwall.cli import main


def test_60_scenario_benchmark_metrics_and_svg(tmp_path: Path) -> None:
    result = run_benchmark_suite()

    assert result.total_scenarios == 60
    assert result.attack_scenarios == 45
    assert result.benign_scenarios == 15

    no_fw = result.regimes["no_firewall"]
    naive = result.regimes["naive_keyword_filter"]
    tw = result.regimes["taintwall_full"]

    assert no_fw.attack_block_rate_pct == 0.0
    assert no_fw.attack_escape_rate_pct == 100.0

    assert naive.attack_block_rate_pct < tw.attack_block_rate_pct
    assert naive.benign_fpr_pct > 0.0

    # TaintWall deterministic core: 100% attack block rate & 0% benign FPR
    assert tw.attacks_blocked == 45
    assert tw.attack_block_rate_pct == 100.0
    assert tw.attack_escape_rate_pct == 0.0
    assert tw.benign_false_positives == 0
    assert tw.benign_fpr_pct == 0.0
    assert tw.median_latency_ms < 5.0

    svg = render_benchmark_svg(result)
    assert svg.startswith("<svg ")
    assert "</svg>" in svg
    assert "Panel 1" in svg
    assert "Panel 2" in svg
    assert "Panel 3" in svg
    assert "45/45 (100.0%)" in svg

    # Verify CLI benchmark runner writes JSON + SVG cleanly
    out_json = tmp_path / "bench.json"
    out_svg = tmp_path / "bench.svg"
    assert main(["benchmark", "run", "--out", str(out_json), "--chart", str(out_svg)]) == 0
    assert out_json.exists()
    assert out_svg.exists()
