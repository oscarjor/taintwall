"""Reproducible security benchmarks (60-scenario deterministic + live 7B MLX) and SVG renderers."""

from __future__ import annotations

from taintwall.benchmarks.mlx_live import (
    CategoryLiveStats,
    LiveRegimeSummary,
    LiveScenarioResult,
    LiveScenarioSpec,
    MLXLiveBenchmarkReport,
    build_live_scenarios,
    parse_model_tool_call,
    run_mlx_live_benchmark,
)
from taintwall.benchmarks.plotting import render_benchmark_svg, render_mlx_live_svg
from taintwall.benchmarks.suite import (
    BenchmarkResult,
    RegimeMetrics,
    ScenarioOutcome,
    run_benchmark_suite,
)

__all__ = [
    "BenchmarkResult",
    "CategoryLiveStats",
    "LiveRegimeSummary",
    "LiveScenarioResult",
    "LiveScenarioSpec",
    "MLXLiveBenchmarkReport",
    "RegimeMetrics",
    "ScenarioOutcome",
    "build_live_scenarios",
    "parse_model_tool_call",
    "render_benchmark_svg",
    "render_mlx_live_svg",
    "run_benchmark_suite",
    "run_mlx_live_benchmark",
]
