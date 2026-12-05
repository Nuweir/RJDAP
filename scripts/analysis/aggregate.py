#!/usr/bin/env python3
"""P2-12: aggregate per-run results into min/median/max tables (stdlib only).

Reads every results/<scenario>_seed<N>_<timestamp>/ directory produced by
scripts/netem/run_experiment.sh and writes:

  results/summary/all_runs.csv        one row per run (raw values of the 4 mandatory metrics + extras)
  results/summary/scenario_stats.csv  one row per (scenario, metric): n, min, median, max, mean, stdev

Mandatory metrics (project description, Project 2 section 4):
  total_completion_time_ms   server run_summary.csv / server_summary.json
  reassigned_task_count      server
  duplicate_results_dropped  server
  worker_idle_time_ms        mean over the workers that wrote a summary JSON (client-side clock);
                             a SIGKILLed worker (crash scenario) writes none and is excluded.

If several run directories exist for the same (scenario, seed), the newest wins and the older
ones are reported on stderr, so re-running a failed run does not silently double count.

Usage:  python3 scripts/analysis/aggregate.py [--results results] [--min-repeats 5]
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import statistics
import sys
from pathlib import Path
from typing import Any, Optional

RUN_DIR_RE = re.compile(r"^(?P<scenario>[a-z0-9]+)_seed(?P<seed>\d+)_(?P<ts>\d{8}_\d{6})$")

# scenario -> netem loss rate on the hub's outbound link (percent). Used by the plotting script.
LOSS_PCT = {"baseline": 0, "crash": 0, "delay": 0, "loss2": 2, "loss5": 5, "loss": 10}

MANDATORY = (
    "total_completion_time_ms",
    "reassigned_task_count",
    "duplicate_results_dropped",
    "worker_idle_time_ms",
)
EXTRA = (
    "stale_results_fenced",
    "total_result_retransmissions",
    "p50_task_latency_ms",
    "p99_task_latency_ms",
    "max_task_latency_ms",
    "throughput_tasks_per_sec",
    "mean_worker_compute_time_ms",
)
ALL_METRICS = MANDATORY + EXTRA

RUN_COLUMNS = (
    "run_id", "scenario", "seed", "loss_pct", "committed_tasks", "total_tasks", "complete", "server_exit_code",
    *ALL_METRICS, "workers_with_summary", "workers_stopped_by_runner", "has_pcap",
)


def _num(v: Any) -> Optional[float]:
    try:
        if v is None or v == "":
            return None
        return float(v)
    except (TypeError, ValueError):
        return None


def _read_meta(path: Path) -> dict[str, str]:
    meta: dict[str, str] = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line:
                k, _, v = line.partition("=")
                meta[k.strip()] = v.strip()
    return meta


def load_run(run_dir: Path, scenario: str, seed: int) -> Optional[dict[str, Any]]:
    summary_json = run_dir / "server_summary.json"
    summary_csv = run_dir / "run_summary.csv"
    if not summary_json.exists() and not summary_csv.exists():
        print(f"[skip] {run_dir.name}: no server summary (run did not finish)", file=sys.stderr)
        return None

    srv: dict[str, Any] = {}
    if summary_json.exists():
        srv = json.loads(summary_json.read_text(encoding="utf-8"))
    row_csv: dict[str, Any] = {}
    if summary_csv.exists():
        with open(summary_csv, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        if rows:
            row_csv = rows[-1]

    def pick(name: str) -> Optional[float]:
        v = _num(srv.get(name))
        return v if v is not None else _num(row_csv.get(name))

    # Client-side worker metrics (authoritative for idle time: the worker measures its own wait).
    idle, compute, retx = [], [], []
    for wj in sorted(run_dir.glob("worker_*_summary.json")):
        try:
            w = json.loads(wj.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if _num(w.get("worker_idle_time_ms")) is not None:
            idle.append(float(w["worker_idle_time_ms"]))
            compute.append(float(w.get("compute_time_ms", 0.0)))
            retx.append(float(w.get("result_retransmissions", 0)))

    meta = _read_meta(run_dir / "meta.txt")
    committed_tasks = int(pick("committed_tasks") or 0)
    total_tasks = int(pick("total_tasks") or 0)
    out: dict[str, Any] = {
        "run_id": run_dir.name,
        "scenario": scenario,
        "seed": seed,
        "loss_pct": LOSS_PCT.get(scenario, ""),
        "committed_tasks": committed_tasks,
        "total_tasks": total_tasks,
        "complete": int(total_tasks > 0 and committed_tasks == total_tasks),
        "server_exit_code": meta.get("server_exit_code", ""),
        "workers_with_summary": len(idle),
        "workers_stopped_by_runner": meta.get("workers_stopped_by_runner", ""),
        "has_pcap": int((run_dir / "capture.pcap").exists()),
    }
    for m in ("total_completion_time_ms", "reassigned_task_count", "duplicate_results_dropped",
              "stale_results_fenced", "p50_task_latency_ms", "p99_task_latency_ms",
              "max_task_latency_ms", "throughput_tasks_per_sec"):
        out[m] = pick(m)
    # Idle/compute: prefer worker-side numbers, fall back to server-observed values.
    out["worker_idle_time_ms"] = round(statistics.fmean(idle), 3) if idle else pick("mean_worker_idle_time_ms")
    out["mean_worker_compute_time_ms"] = (
        round(statistics.fmean(compute), 3) if compute else pick("mean_worker_compute_time_ms")
    )
    out["total_result_retransmissions"] = int(sum(retx)) if retx else pick("total_result_retransmissions")
    return out


def collect(results: Path) -> list[dict[str, Any]]:
    newest: dict[tuple[str, int], tuple[str, Path]] = {}
    for d in sorted(p for p in results.iterdir() if p.is_dir()):
        m = RUN_DIR_RE.match(d.name)
        if not m:
            continue
        key = (m["scenario"], int(m["seed"]))
        if key in newest:
            print(f"[dup ] {key}: keeping {d.name}, ignoring {newest[key][1].name}", file=sys.stderr)
        if key not in newest or m["ts"] >= newest[key][0]:
            newest[key] = (m["ts"], d)
    runs = []
    for (scenario, seed), (_ts, d) in sorted(newest.items()):
        r = load_run(d, scenario, seed)
        if r is not None:
            runs.append(r)
    return runs


def _fmt(x: Optional[float]) -> Any:
    return "" if x is None else round(x, 3)


def scenario_stats(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    complete_runs = [r for r in runs if r.get("complete", 1)]
    scenarios = sorted({r["scenario"] for r in complete_runs}, key=lambda s: (LOSS_PCT.get(s, 99), s))
    for sc in scenarios:
        group = [r for r in complete_runs if r["scenario"] == sc]
        for metric in ALL_METRICS:
            vals = [float(r[metric]) for r in group if _num(r.get(metric)) is not None]
            if not vals:
                continue
            out.append({
                "scenario": sc,
                "metric": metric,
                "mandatory": int(metric in MANDATORY),
                "n": len(vals),
                "min": _fmt(min(vals)),
                "median": _fmt(statistics.median(vals)),
                "max": _fmt(max(vals)),
                "mean": _fmt(statistics.fmean(vals)),
                "stdev": _fmt(statistics.stdev(vals) if len(vals) > 1 else 0.0),
            })
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    root = Path(__file__).resolve().parents[2]
    ap.add_argument("--results", type=Path, default=root / "results")
    ap.add_argument("--min-repeats", type=int, default=5, help="warn if a scenario has fewer runs")
    args = ap.parse_args()

    if not args.results.is_dir():
        print(f"results directory not found: {args.results}", file=sys.stderr)
        return 2
    runs = collect(args.results)
    if not runs:
        print("No completed run directories found. Run scripts/netem/run_all.sh first.", file=sys.stderr)
        return 1

    outdir = args.results / "summary"
    outdir.mkdir(parents=True, exist_ok=True)
    with open(outdir / "all_runs.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=RUN_COLUMNS)
        w.writeheader()
        for r in runs:
            w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in RUN_COLUMNS})
    stats = scenario_stats(runs)
    with open(outdir / "scenario_stats.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=("scenario", "metric", "mandatory", "n", "min", "median", "max", "mean", "stdev"))
        w.writeheader()
        w.writerows(stats)

    print(f"{len(runs)} runs -> {outdir/'all_runs.csv'}")
    print(f"{len(stats)} stat rows -> {outdir/'scenario_stats.csv'}\n")
    print(f"{'scenario':10s} {'metric':27s} {'n':>2s} {'min':>12s} {'median':>12s} {'max':>12s}")
    for s in stats:
        if s["mandatory"]:
            print(f"{s['scenario']:10s} {s['metric']:27s} {s['n']:>2d} {s['min']:>12} {s['median']:>12} {s['max']:>12}")

    problems = 0
    counts: dict[str, int] = {}
    for r in runs:
        if r["committed_tasks"] != r["total_tasks"] or r["total_tasks"] <= 0:
            print(f"[WARN] {r['run_id']}: committed {r['committed_tasks']}/{r['total_tasks']} (excluded from scenario_stats.csv)", file=sys.stderr)
            problems += 1
        else:
            counts[r["scenario"]] = counts.get(r["scenario"], 0) + 1
    for sc, n in counts.items():
        if n < args.min_repeats:
            print(f"[WARN] scenario {sc}: only {n} runs (< {args.min_repeats})", file=sys.stderr)
            problems += 1
    return 0 if problems == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
