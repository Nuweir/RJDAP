"""Metrics aggregation and CSV export utilities for RJDAP-LF v1."""

from __future__ import annotations

import csv
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

RUN_SUMMARY_COLUMNS: tuple[str, ...] = (
    "run_id",
    "scenario",
    "timestamp_utc",
    "total_tasks",
    "min_workers",
    "registered_workers",
    "timeout_ms",
    "range_size",
    "seed",
    "committed_tasks",
    "total_completion_time_ms",
    "throughput_tasks_per_sec",
    "reassigned_task_count",
    "duplicate_results_dropped",
    "stale_results_fenced",
    "malformed_packets_dropped",
    "mean_task_latency_ms",
    "p50_task_latency_ms",
    "p95_task_latency_ms",
    "p99_task_latency_ms",
    "max_task_latency_ms",
    "total_physical_executions",
    "total_result_retransmissions",
    "mean_worker_compute_time_ms",
    "mean_worker_idle_time_ms",
    "mean_worker_active_session_ms",
    "worker_utilization_pct",
    "server_packets_tx",
    "server_packets_rx",
    "server_bytes_tx",
    "server_bytes_rx",
)

TASK_DISTRIBUTION_COLUMNS: tuple[str, ...] = (
    "run_id",
    "scenario",
    "task_id",
    "worker_id",
    "attempt_num",
    "fence_token",
    "was_reassigned",
    "first_dispatch_offset_ms",
    "commit_offset_ms",
    "task_latency_ms",
    "final_attempt_latency_ms",
    "compute_time_us",
    "matched_count",
    "best_nonce",
    "digest_head",
)


def compute_percentile(values: Sequence[float], pct: float) -> float:
    """Compute a percentile (0..100) using linear interpolation on a sorted sequence."""
    if not values:
        return 0.0
    if pct <= 0.0:
        return float(min(values))
    if pct >= 100.0:
        return float(max(values))

    ordered = sorted(float(v) for v in values)
    n = len(ordered)
    if n == 1:
        return ordered[0]

    rank = (pct / 100.0) * (n - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    weight = rank - lo
    return ordered[lo] * (1.0 - weight) + ordered[hi] * weight


def summarize_latencies(latencies_ms: Sequence[float]) -> dict[str, float]:
    """Compute summary statistics (mean, p50, p95, p99, max) over task latencies in ms."""
    if not latencies_ms:
        return {
            "mean_task_latency_ms": 0.0,
            "p50_task_latency_ms": 0.0,
            "p95_task_latency_ms": 0.0,
            "p99_task_latency_ms": 0.0,
            "max_task_latency_ms": 0.0,
        }
    mean_val = sum(latencies_ms) / len(latencies_ms)
    return {
        "mean_task_latency_ms": round(mean_val, 3),
        "p50_task_latency_ms": round(compute_percentile(latencies_ms, 50.0), 3),
        "p95_task_latency_ms": round(compute_percentile(latencies_ms, 95.0), 3),
        "p99_task_latency_ms": round(compute_percentile(latencies_ms, 99.0), 3),
        "max_task_latency_ms": round(max(latencies_ms), 3),
    }


def _aggregate_worker_summaries(
    worker_summaries: Sequence[Mapping[str, Any]] | None,
) -> dict[str, Any]:
    if not worker_summaries:
        return {
            "total_physical_executions": "",
            "total_result_retransmissions": "",
            "mean_worker_compute_time_ms": "",
            "mean_worker_idle_time_ms": "",
            "mean_worker_active_session_ms": "",
            "worker_utilization_pct": "",
        }

    n = len(worker_summaries)
    total_exec = sum(int(w.get("tasks_executed", 0)) for w in worker_summaries)
    total_retx = sum(int(w.get("result_retransmissions", 0)) for w in worker_summaries)
    total_compute = sum(float(w.get("compute_time_ms", 0.0)) for w in worker_summaries)
    total_idle = sum(float(w.get("worker_idle_time_ms", 0.0)) for w in worker_summaries)
    total_active = sum(
        float(
            w.get(
                "active_session_ms",
                float(w.get("compute_time_ms", 0.0)) + float(w.get("worker_idle_time_ms", 0.0)),
            )
        )
        for w in worker_summaries
    )

    util_pct = (total_compute / total_active * 100.0) if total_active > 0.0 else 0.0
    return {
        "total_physical_executions": total_exec,
        "total_result_retransmissions": total_retx,
        "mean_worker_compute_time_ms": round(total_compute / n, 3),
        "mean_worker_idle_time_ms": round(total_idle / n, 3),
        "mean_worker_active_session_ms": round(total_active / n, 3),
        "worker_utilization_pct": round(util_pct, 3),
    }


def build_run_summary_row(
    server_summary: Mapping[str, Any],
    worker_summaries: Sequence[Mapping[str, Any]] | None = None,
    *,
    run_id: str = "",
    scenario: str = "baseline",
    timestamp_utc: str | None = None,
) -> dict[str, Any]:
    """Build a flat dictionary conforming to RUN_SUMMARY_COLUMNS."""
    ts = timestamp_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    worker_agg = _aggregate_worker_summaries(worker_summaries)

    total_time_ms = float(server_summary.get("total_completion_time_ms", 0.0))
    committed = int(server_summary.get("committed_tasks", 0))
    throughput = float(
        server_summary.get(
            "throughput_tasks_per_sec",
            round(committed / (total_time_ms / 1000.0), 3) if total_time_ms > 0.0 else 0.0,
        )
    )

    row: dict[str, Any] = {
        "run_id": run_id,
        "scenario": scenario,
        "timestamp_utc": ts,
        "total_tasks": int(server_summary.get("total_tasks", 0)),
        "min_workers": int(server_summary.get("min_workers", 0)),
        "registered_workers": int(server_summary.get("registered_workers", 0)),
        "timeout_ms": int(server_summary.get("timeout_ms", 0)),
        "range_size": int(server_summary.get("range_size", 0)),
        "seed": int(server_summary.get("seed", 0)),
        "committed_tasks": committed,
        "total_completion_time_ms": round(total_time_ms, 3),
        "throughput_tasks_per_sec": round(throughput, 3),
        "reassigned_task_count": int(server_summary.get("reassigned_task_count", 0)),
        "duplicate_results_dropped": int(server_summary.get("duplicate_results_dropped", 0)),
        "stale_results_fenced": int(server_summary.get("stale_results_fenced", 0)),
        "malformed_packets_dropped": int(server_summary.get("malformed_packets_dropped", 0)),
        "mean_task_latency_ms": float(server_summary.get("mean_task_latency_ms", 0.0)),
        "p50_task_latency_ms": float(server_summary.get("p50_task_latency_ms", 0.0)),
        "p95_task_latency_ms": float(server_summary.get("p95_task_latency_ms", 0.0)),
        "p99_task_latency_ms": float(server_summary.get("p99_task_latency_ms", 0.0)),
        "max_task_latency_ms": float(server_summary.get("max_task_latency_ms", 0.0)),
        "server_packets_tx": int(server_summary.get("packets_tx", 0)),
        "server_packets_rx": int(server_summary.get("packets_rx", 0)),
        "server_bytes_tx": int(server_summary.get("bytes_tx", 0)),
        "server_bytes_rx": int(server_summary.get("bytes_rx", 0)),
    }
    row.update(worker_agg)
    return row


def export_run_summary_csv(
    csv_path: Path,
    server_summary: Mapping[str, Any],
    worker_summaries: Sequence[Mapping[str, Any]] | None = None,
    *,
    run_id: str = "",
    scenario: str = "baseline",
    timestamp_utc: str | None = None,
    append: bool = True,
) -> Path:
    """Export a single per-run summary row to CSV (creating header if needed)."""
    csv_path = Path(csv_path)
    csv_path.parent.mkdir(parents=True, exist_ok=True)

    write_header = (not append) or (not csv_path.exists()) or (csv_path.stat().st_size == 0)
    mode = "a" if append else "w"
    row = build_run_summary_row(
        server_summary,
        worker_summaries,
        run_id=run_id,
        scenario=scenario,
        timestamp_utc=timestamp_utc,
    )

    with open(csv_path, mode, newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=RUN_SUMMARY_COLUMNS)
        if write_header:
            writer.writeheader()
        writer.writerow(row)

    return csv_path


def export_task_distribution_csv(
    csv_path: Path,
    task_records: Sequence[Mapping[str, Any]],
    *,
    run_id: str = "",
    scenario: str = "baseline",
    append: bool = False,
) -> Path:
    """Export per-task commit and latency distribution rows to CSV."""
    csv_path = Path(csv_path)
    csv_path.parent.mkdir(parents=True, exist_ok=True)

    write_header = (not append) or (not csv_path.exists()) or (csv_path.stat().st_size == 0)
    mode = "a" if append else "w"

    sorted_records = sorted(task_records, key=lambda rec: int(rec["task_id"]))
    with open(csv_path, mode, newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=TASK_DISTRIBUTION_COLUMNS)
        if write_header:
            writer.writeheader()
        for rec in sorted_records:
            writer.writerow(
                {
                    "run_id": rec.get("run_id", run_id),
                    "scenario": rec.get("scenario", scenario),
                    "task_id": int(rec["task_id"]),
                    "worker_id": int(rec["worker_id"]),
                    "attempt_num": int(rec["attempt_num"]),
                    "fence_token": int(rec["fence_token"]),
                    "was_reassigned": int(bool(rec.get("was_reassigned", int(rec["attempt_num"]) > 1))),
                    "first_dispatch_offset_ms": round(float(rec.get("first_dispatch_offset_ms", 0.0)), 3),
                    "commit_offset_ms": round(float(rec.get("commit_offset_ms", 0.0)), 3),
                    "task_latency_ms": round(float(rec.get("task_latency_ms", 0.0)), 3),
                    "final_attempt_latency_ms": round(float(rec.get("final_attempt_latency_ms", 0.0)), 3),
                    "compute_time_us": int(rec.get("compute_time_us", 0)),
                    "matched_count": int(rec.get("matched_count", 0)),
                    "best_nonce": int(rec.get("best_nonce", 0)),
                    "digest_head": f"0x{int(rec.get('digest_head', 0)):08X}",
                }
            )

    return csv_path
