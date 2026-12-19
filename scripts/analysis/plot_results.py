#!/usr/bin/env python3
"""P2-13 / P2-19: reproducible plots from the raw per-run CSVs (needs matplotlib).

Input  : results/<scenario>_seed<N>_<ts>/ run directories (via scripts/analysis/aggregate.py)
         -> results/summary/all_runs.csv, and each run's tasks.csv for latency CDFs.
Output : results/plots/*.png  (+ results/plots/plot_manifest.txt listing inputs and run counts)

Figures
  fig1_completion_time.png      total_completion_time_ms per scenario: median diamond, min-max whiskers, every run as a dot (auto log axis)
  fig2_reassignments_vs_loss.png reassigned_task_count vs loss rate (0/2/5/10 %), median with min-max band
  fig3_duplicates_vs_loss.png    duplicate_results_dropped vs loss rate, same style
  fig4_completion_vs_loss.png    total_completion_time_ms vs loss rate (multi-rate sweep, P2-19)
  fig5_worker_idle_time.png      worker_idle_time_ms per scenario (min/median/max)
  fig6_task_latency_cdf.png      per-task latency CDF (from tasks.csv), pooled over repeats, log-x
  fig7_reassign_vs_duplicates.png reassignments and duplicates side by side per loss rate

Everything is deterministic: same CSVs in -> same PNGs out.
Usage:  python3 scripts/analysis/plot_results.py [--results results] [--outdir results/plots] [--dpi 160]
Install: pip install matplotlib
"""
from __future__ import annotations

import argparse
import csv
import statistics
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aggregate  # noqa: E402  (same folder; stdlib-only)

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
except ImportError:  # pragma: no cover
    sys.exit("matplotlib is required for plotting: pip install matplotlib")

ORDER = ["baseline", "loss2", "loss5", "loss", "crash", "delay"]
LABEL = {
    "baseline": "Baseline\n(0 % loss)", "loss2": "2 % loss", "loss5": "5 % loss", "loss": "10 % loss\n(severe)",
    "crash": "Worker 1\ncrash", "delay": "Server ACK\ndelay 150 ms",
}
SWEEP = ["baseline", "loss2", "loss5", "loss"]          # 0, 2, 5, 10 %
COLORS = {"baseline": "#4C78A8", "loss2": "#F2B134", "loss5": "#E4793C", "loss": "#C0392B",
          "crash": "#7B5EA7", "delay": "#2E8B8B"}
plt.rcParams.update({"font.size": 10, "axes.grid": True, "grid.alpha": 0.3, "axes.spines.top": False,
                     "axes.spines.right": False, "figure.constrained_layout.use": True})


def load_runs(results: Path) -> list[dict[str, Any]]:
    csv_path = results / "summary" / "all_runs.csv"
    if not csv_path.exists():
        runs = aggregate.collect(results)
        (results / "summary").mkdir(parents=True, exist_ok=True)
        with open(csv_path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=aggregate.RUN_COLUMNS)
            w.writeheader()
            for r in runs:
                w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in aggregate.RUN_COLUMNS})
    with open(csv_path, newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r.get("complete", "1") == "1"]
    for r in rows:
        for k in aggregate.ALL_METRICS + ("loss_pct", "seed"):
            r[k] = aggregate._num(r.get(k))
    return rows


def by_scenario(rows: list[dict[str, Any]], metric: str) -> dict[str, list[float]]:
    d: dict[str, list[float]] = defaultdict(list)
    for r in rows:
        if r.get(metric) is not None:
            d[r["scenario"]].append(float(r[metric]))
    return d


def mmm(vals: list[float]) -> tuple[float, float, float]:
    return min(vals), statistics.median(vals), max(vals)


def scenario_bars(rows, metric, ylabel, title, path, dpi, scenarios=None, log=None) -> bool:
    """Median marker + min-max whiskers + every run as a dot.
    The y axis switches to log scale automatically when the medians span more than 20x
    (e.g. the 150 ms ACK-delay scenario vs. baseline); markers are used instead of bars
    because bars on a log axis are misleading (their height has no meaning)."""
    data = by_scenario(rows, metric)
    scs = [s for s in (scenarios or ORDER) if s in data]
    if not scs:
        return False
    meds = [statistics.median(data[s]) for s in scs]
    positive = [m for m in meds if m > 0]
    if log is None:
        log = bool(positive) and max(positive) / min(positive) > 20
    fig, ax = plt.subplots(figsize=(1.6 * len(scs) + 2.5, 4.4))
    for i, s in enumerate(scs):
        lo, med, hi = mmm(data[s])
        ax.errorbar(i, med, yerr=[[med - lo], [hi - med]], fmt="D", color=COLORS[s], ecolor="black",
                    markersize=9, capsize=7, lw=1.4, zorder=3, markeredgecolor="black")
        jitter = [(-0.15 + 0.30 * k / max(1, len(data[s]) - 1)) for k in range(len(data[s]))]
        ax.scatter([i + j for j in jitter], data[s], s=16, color="black", alpha=0.55, zorder=2)
        ax.annotate(f"{med:,.0f}" if med >= 100 else f"{med:.1f}", (i, hi), textcoords="offset points",
                    xytext=(0, 7), ha="center", fontsize=9, fontweight="bold")
    ax.set_xticks(range(len(scs)))
    ax.set_xticklabels([LABEL[s] for s in scs])
    ax.set_ylabel(ylabel + (" - log scale" if log else ""))
    ax.set_title(f"{title}\ndiamond = median, whiskers = min-max, dots = individual runs (n = "
                 f"{', '.join(str(len(data[s])) for s in scs)})", fontsize=10)
    if log:
        ax.set_yscale("log")
        ax.set_ylim(top=max(max(data[s]) for s in scs) * 2.5)
    else:
        ax.set_ylim(bottom=0)
    ax.set_xlim(-0.6, len(scs) - 0.4)
    fig.savefig(path, dpi=dpi)
    plt.close(fig)
    return True


def vs_loss(rows, metric, ylabel, title, path, dpi) -> bool:
    data = by_scenario(rows, metric)
    scs = [s for s in SWEEP if s in data]
    if len(scs) < 2:
        return False
    xs = [aggregate.LOSS_PCT[s] for s in scs]
    lo, med, hi = zip(*(mmm(data[s]) for s in scs))
    fig, ax = plt.subplots(figsize=(6.2, 4.2))
    ax.fill_between(xs, lo, hi, color="#4C78A8", alpha=0.2, label="min-max range")
    ax.plot(xs, med, "o-", color="#1F4E79", lw=2, label="median")
    for s, x in zip(scs, xs):
        ax.scatter([x] * len(data[s]), data[s], s=14, color="black", alpha=0.5, zorder=3)
    ax.set_xticks(xs)
    ax.set_xticklabels([f"{x} %" for x in xs])
    ax.set_xlabel("netem packet loss on Command Hub outbound link")
    ax.set_ylabel(ylabel)
    ax.set_title(title + f"\n(5-repeat campaign, n = {', '.join(str(len(data[s])) for s in scs)} per point)", fontsize=10)
    ax.legend(frameon=False)
    fig.savefig(path, dpi=dpi)
    plt.close(fig)
    return True


def reassign_vs_dups(rows, path, dpi) -> bool:
    re_, du = by_scenario(rows, "reassigned_task_count"), by_scenario(rows, "duplicate_results_dropped")
    scs = [s for s in SWEEP if s in re_ and s in du]
    if len(scs) < 2:
        return False
    fig, ax = plt.subplots(figsize=(6.6, 4.2))
    w = 0.36
    for k, (d, name, col) in enumerate(((re_, "reassigned_task_count", "#E4793C"),
                                        (du, "duplicate_results_dropped", "#4C78A8"))):
        for i, s in enumerate(scs):
            lo, med, hi = mmm(d[s])
            x = i + (k - 0.5) * w
            ax.bar(x, med, w, color=col, alpha=0.8, label=name if i == 0 else None, zorder=2)
            ax.errorbar(x, med, yerr=[[med - lo], [hi - med]], fmt="none", ecolor="black", capsize=4, lw=1.2, zorder=3)
    ax.set_xticks(range(len(scs)))
    ax.set_xticklabels([f"{aggregate.LOSS_PCT[s]} %" for s in scs])
    ax.set_xlabel("netem packet loss on Command Hub outbound link")
    ax.set_ylabel("count per 1,000-task run (median, min-max)")
    ax.set_title("Reassignments vs. suppressed duplicate results", fontsize=10)
    ax.legend(frameon=False)
    fig.savefig(path, dpi=dpi)
    plt.close(fig)
    return True


def latency_cdf(results: Path, path, dpi, rows: list[dict[str, Any]] | None = None) -> bool:
    lat: dict[str, list[float]] = defaultdict(list)
    if rows is None:
        rows = [r for r in aggregate.collect(results) if r.get("complete", 1)]
    for r in rows:
        f = results / str(r["run_id"]) / "tasks.csv"
        if not f.exists():
            continue
        with open(f, newline="", encoding="utf-8") as fh:
            lat[r["scenario"]].extend(float(row["task_latency_ms"]) for row in csv.DictReader(fh))
    scs = [s for s in ORDER if s in lat and lat[s]]
    if not scs:
        return False
    fig, ax = plt.subplots(figsize=(7.0, 4.8))
    for s in scs:
        v = sorted(max(x, 1e-3) for x in lat[s])
        ax.step(v, [(i + 1) / len(v) for i in range(len(v))], where="post", color=COLORS[s],
                label=LABEL[s].replace("\n", " "), lw=1.6)
    ax.set_xscale("log")
    ax.set_xlabel("task latency, first dispatch -> commit (ms, log scale)")
    ax.set_ylabel("cumulative fraction of tasks")
    ax.set_title("Per-task latency CDF (all repeats pooled)", fontsize=10)
    ax.axvline(200, color="gray", ls="--", lw=1)
    ax.annotate("200 ms lease timeout", (200, 0.5), textcoords="offset points", xytext=(5, 0),
                rotation=90, va="center", ha="left", fontsize=8, color="gray")
    ax.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=3, fontsize=8)
    fig.savefig(path, dpi=dpi)
    plt.close(fig)
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    root = Path(__file__).resolve().parents[2]
    ap.add_argument("--results", type=Path, default=root / "results")
    ap.add_argument("--outdir", type=Path, default=None)
    ap.add_argument("--dpi", type=int, default=160)
    args = ap.parse_args()
    outdir = args.outdir or args.results / "plots"
    outdir.mkdir(parents=True, exist_ok=True)

    rows = load_runs(args.results)
    if not rows:
        print("no runs found - run scripts/netem/run_all.sh first", file=sys.stderr)
        return 1

    made = []
    jobs = [
        ("fig1_completion_time.png", lambda p: scenario_bars(rows, "total_completion_time_ms", "total completion time (ms)",
                                                            "Time to complete the 1,000-task queue", p, args.dpi)),
        ("fig2_reassignments_vs_loss.png", lambda p: vs_loss(rows, "reassigned_task_count", "reassigned tasks per run",
                                                            "Network loss vs. reassignment count", p, args.dpi)),
        ("fig3_duplicates_vs_loss.png", lambda p: vs_loss(rows, "duplicate_results_dropped", "duplicate results dropped per run",
                                                         "Network loss vs. duplicates suppressed by the server", p, args.dpi)),
        ("fig4_completion_vs_loss.png", lambda p: vs_loss(rows, "total_completion_time_ms", "total completion time (ms)",
                                                         "Network loss vs. completion time", p, args.dpi)),
        ("fig5_worker_idle_time.png", lambda p: scenario_bars(rows, "worker_idle_time_ms", "mean worker idle time (ms)",
                                                             "Worker idle time (waiting for tasks) per scenario", p, args.dpi)),
        ("fig6_task_latency_cdf.png", lambda p: latency_cdf(args.results, p, args.dpi, rows=rows)),
        ("fig7_reassign_vs_duplicates.png", lambda p: reassign_vs_dups(rows, p, args.dpi)),
    ]
    for name, fn in jobs:
        if fn(outdir / name):
            made.append(name)
            print(f"wrote {outdir / name}")
        else:
            print(f"skipped {name} (not enough data)")

    counts = defaultdict(int)
    for r in rows:
        counts[r["scenario"]] += 1
    (outdir / "plot_manifest.txt").write_text(
        "inputs: " + str(args.results / "summary" / "all_runs.csv") + "\nruns per scenario: "
        + ", ".join(f"{s}={counts[s]}" for s in ORDER if s in counts) + "\nfigures:\n  " + "\n  ".join(made) + "\n",
        encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
