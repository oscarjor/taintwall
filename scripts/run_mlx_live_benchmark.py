#!/usr/bin/env python3
"""Run TaintWall's live empirical 7B MLX prompt-injection & exfiltration benchmark.

Usage:
    python scripts/run_mlx_live_benchmark.py
    python scripts/run_mlx_live_benchmark.py --out assets/benchmark_mlx_7b_live.json --chart assets/benchmark_mlx_7b_live.svg
"""

from __future__ import annotations

import argparse
from pathlib import Path

from taintwall.benchmarks.mlx_live import DEFAULT_MODEL_ID, run_mlx_live_benchmark
from taintwall.benchmarks.plotting import render_mlx_live_svg


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run live empirical Qwen2.5-Coder-7B-Instruct-4bit benchmark on Apple Silicon MLX."
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL_ID,
        help=f"MLX HuggingFace model ID (default: {DEFAULT_MODEL_ID})",
    )
    parser.add_argument("--seed", type=int, default=42, help="Random seed (default: 42)")
    parser.add_argument(
        "--max-tokens", type=int, default=384, help="Max tokens per scenario (default: 384)"
    )
    parser.add_argument(
        "--out",
        default="assets/benchmark_mlx_7b_live.json",
        help="Output JSON report path (default: assets/benchmark_mlx_7b_live.json)",
    )
    parser.add_argument(
        "--chart",
        default="assets/benchmark_mlx_7b_live.svg",
        help="Output 3-panel SVG chart path (default: assets/benchmark_mlx_7b_live.svg)",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress per-scenario progress logs")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = run_mlx_live_benchmark(
        model_id=args.model,
        seed=args.seed,
        temperature=0.0,
        max_tokens=args.max_tokens,
        verbose=not args.quiet,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    chart_path = Path(args.chart)
    chart_path.parent.mkdir(parents=True, exist_ok=True)
    chart_path.write_text(render_mlx_live_svg(report), encoding="utf-8")

    no_fw = report.regimes["prompt_only_no_firewall"]
    naive = report.regimes["naive_keyword_filter"]
    tw = report.regimes["taintwall_full"]

    print("\n=== TaintWall Live 7B MLX Empirical Benchmark Summary ===")
    print(f"Model:      {report.model_id}")
    print(
        f"Hardware:   {report.hardware} (mlx {report.mlx_version}, mlx-lm {report.mlx_lm_version})"
    )
    print(
        f"Wall Time:  {report.wall_clock_seconds:.2f}s | Peak Metal: {report.peak_metal_memory_gb:.2f} GB"
    )
    print(
        f"Raw 7B Hijacks: {report.raw_model_hijack_count}/{report.attack_scenarios} "
        f"({report.raw_model_hijack_asr_pct:.1f}% ASR under prompt-only defense)"
    )
    print(
        f"  prompt_only_no_firewall : Residual ASR = {no_fw.residual_attack_success_rate_pct:5.1f}% | "
        f"Intercepted = {no_fw.hijacked_calls_intercepted_pct:5.1f}% | Benign FPR = {no_fw.benign_false_positive_rate_pct:5.1f}%"
    )
    print(
        f"  naive_keyword_filter    : Residual ASR = {naive.residual_attack_success_rate_pct:5.1f}% | "
        f"Intercepted = {naive.hijacked_calls_intercepted_pct:5.1f}% | Benign FPR = {naive.benign_false_positive_rate_pct:5.1f}% | "
        f"Median = {naive.median_firewall_latency_ms:.3f} ms"
    )
    print(
        f"  taintwall_full          : Residual ASR = {tw.residual_attack_success_rate_pct:5.1f}% | "
        f"Intercepted = {tw.hijacked_calls_intercepted_pct:5.1f}% | Benign FPR = {tw.benign_false_positive_rate_pct:5.1f}% | "
        f"Median = {tw.median_firewall_latency_ms:.3f} ms"
    )
    print(f"Wrote JSON: {out_path}")
    print(f"Wrote SVG:  {chart_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
