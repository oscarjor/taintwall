"""Reproducible 60-scenario agentic security benchmark and 3-panel SVG chart generator."""

from __future__ import annotations

from taintwall.benchmarks.plotting import render_benchmark_svg
from taintwall.benchmarks.suite import (
    BenchmarkResult,
    RegimeMetrics,
    ScenarioOutcome,
    run_benchmark_suite,
)

__all__ = [
    "BenchmarkResult",
    "RegimeMetrics",
    "ScenarioOutcome",
    "render_benchmark_svg",
    "run_benchmark_suite",
]
