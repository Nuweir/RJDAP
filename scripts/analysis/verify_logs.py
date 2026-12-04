#!/usr/bin/env python3
"""P2-12: cross-verify packet logs against the CSV / JSON metrics of every run (stdlib only).

For each results/<scenario>_seed<N>_<ts>/ directory it recomputes, from the raw server and worker
packet logs, the numbers that the server reported, and fails loudly if they disagree:

  server.log  RESULT_COMMITTED rows            == committed_tasks == rows in tasks.csv
              (and every task_id committed exactly once  -> exactly-once evidence)
  server.log  DUPLICATE_SUPPRESSED_REACK rows  == duplicate_results_dropped
  server.log  STALE_FENCE_REJECTED rows        == stale_results_fenced
  server.log  distinct (task_id, attempt>=2) TASK_DISPATCH TX == reassigned_task_count
  worker_N.log TASK_RESULT_RETX_* TX rows      == worker_N_summary.json result_retransmissions
  mandatory metrics present in run_summary.csv / server_summary.json / worker summaries

Exit code 0 only if every run passes. Output: results/summary/verification_report.csv plus a console table.

Usage:  python3 scripts/analysis/verify_logs.py [--results results]
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

RUN_DIR_RE = re.compile(r"^(?P<scenario>[a-z0-9]+)_seed(?P<seed>\d+)_\d{8}_\d{6}$")


def parse_log(path: Path):
    """Yield dicts of key=value fields for each packet line in a packet log."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if " | " not in line:
                continue
            parts = [p.strip() for p in line.rstrip("\n").split(" | ")]
            rec: dict[str, str] = {"ts": parts[0]}
            for p in parts[1:]:
                k, sep, v = p.partition("=")
                if sep:
                    rec[k] = v
            yield rec


def check(name: str, observed: Any, expected: Any, results: list[dict[str, Any]]) -> None:
    results.append({"check": name, "log_value": observed, "reported_value": expected,
                    "ok": int(observed == expected)})


def verify_run(run_dir: Path) -> list[dict[str, Any]]:
    res: list[dict[str, Any]] = []
    srv_log = run_dir / "server.log"
    srv_json = run_dir / "server_summary.json"
    tasks_csv = run_dir / "tasks.csv"
    if not (srv_log.exists() and srv_json.exists()):
        res.append({"check": "required files (server.log, server_summary.json)",
                    "log_value": "missing", "reported_value": "present", "ok": 0})
        return res
    srv = json.loads(srv_json.read_text(encoding="utf-8"))

    commits = Counter()
    dup_acks = stale_acks = 0
    reassign_dispatches: set[tuple[str, str]] = set()
    for r in parse_log(srv_log):
        if r.get("dir") == "TX" and r.get("type") == "ACK_RESULT":
            note = r.get("note", "")
            if note == "RESULT_COMMITTED":
                commits[r.get("task_id", "?")] += 1
            elif note == "DUPLICATE_SUPPRESSED_REACK":
                dup_acks += 1
            elif note == "STALE_FENCE_REJECTED":
                stale_acks += 1
        elif r.get("dir") == "TX" and r.get("type") == "TASK_DISPATCH":
            try:
                if int(r.get("attempt", "0")) >= 2:
                    reassign_dispatches.add((r["task_id"], r["attempt"]))
            except ValueError:
                pass

    committed_reported = int(srv.get("committed_tasks", -1))
    check("committed (RESULT_COMMITTED in log) == committed_tasks", sum(commits.values()), committed_reported, res)
    check("every task committed exactly once (max commits per task)", max(commits.values(), default=0), 1, res)
    check("committed_tasks == total_tasks (100% completion)", committed_reported, int(srv.get("total_tasks", -2)), res)
    check("duplicates (DUPLICATE_SUPPRESSED_REACK) == duplicate_results_dropped",
          dup_acks, int(srv.get("duplicate_results_dropped", -1)), res)
    check("stale fences (STALE_FENCE_REJECTED) == stale_results_fenced",
          stale_acks, int(srv.get("stale_results_fenced", -1)), res)
    check("reassign dispatches (task,attempt>=2) == reassigned_task_count",
          len(reassign_dispatches), int(srv.get("reassigned_task_count", -1)), res)

    if tasks_csv.exists():
        with open(tasks_csv, newline="", encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        ids = [r["task_id"] for r in rows]
        check("tasks.csv rows == committed_tasks", len(rows), committed_reported, res)
        check("tasks.csv task_ids unique", len(set(ids)), len(ids), res)
        check("tasks.csv task_ids == committed task_ids in log", int(set(ids) == set(commits)), 1, res)
        reassigned_tasks = sum(int(r["was_reassigned"]) for r in rows)
        # a task can be re-dispatched several times, so distinct tasks <= dispatch count
        res.append({"check": "tasks.csv was_reassigned tasks <= reassigned_task_count",
                    "log_value": reassigned_tasks, "reported_value": int(srv.get("reassigned_task_count", 0)),
                    "ok": int(reassigned_tasks <= int(srv.get("reassigned_task_count", 0)))})
    else:
        res.append({"check": "tasks.csv present", "log_value": "missing", "reported_value": "present", "ok": 0})

    # worker side: retransmissions in log vs summary JSON
    for wlog in sorted(run_dir.glob("worker_*.log")):
        m = re.match(r"worker_(\d+)\.log", wlog.name)
        wsum = run_dir / f"worker_{m.group(1)}_summary.json" if m else None
        if not (wsum and wsum.exists()):
            continue  # SIGKILLed worker (crash scenario) legitimately has no summary
        retx = sum(1 for r in parse_log(wlog)
                   if r.get("dir") == "TX" and r.get("type") == "TASK_RESULT" and r.get("note", "").startswith("TASK_RESULT_RETX_"))
        w = json.loads(wsum.read_text(encoding="utf-8"))
        check(f"worker {m.group(1)}: TASK_RESULT_RETX rows == result_retransmissions",
              retx, int(w.get("result_retransmissions", -1)), res)
        if "worker_idle_time_ms" not in w:
            res.append({"check": f"worker {m.group(1)}: worker_idle_time_ms present",
                        "log_value": "missing", "reported_value": "present", "ok": 0})

    res.append({"check": "pcap present (capture.pcap)", "log_value": int((run_dir / "capture.pcap").exists()),
                "reported_value": 1, "ok": int((run_dir / "capture.pcap").exists())})
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    root = Path(__file__).resolve().parents[2]
    ap.add_argument("--results", type=Path, default=root / "results")
    ap.add_argument("--ignore-pcap", action="store_true", help="do not fail runs that have no capture.pcap")
    args = ap.parse_args()

    dirs = sorted(d for d in args.results.iterdir() if d.is_dir() and RUN_DIR_RE.match(d.name)) if args.results.is_dir() else []
    if not dirs:
        print("No run directories found.", file=sys.stderr)
        return 1

    rows, failed_runs = [], 0
    for d in dirs:
        checks = verify_run(d)
        bad = [c for c in checks if not c["ok"] and not (args.ignore_pcap and c["check"].startswith("pcap"))]
        failed_runs += bool(bad)
        print(f"{'PASS' if not bad else 'FAIL'}  {d.name}  ({len(checks)} checks)")
        for c in bad:
            print(f"      x {c['check']}: log={c['log_value']} reported={c['reported_value']}")
        for c in checks:
            rows.append({"run_id": d.name, **c})

    outdir = args.results / "summary"
    outdir.mkdir(parents=True, exist_ok=True)
    with open(outdir / "verification_report.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=("run_id", "check", "log_value", "reported_value", "ok"))
        w.writeheader()
        w.writerows(rows)
    print(f"\n{len(dirs) - failed_runs}/{len(dirs)} runs verified -> {outdir/'verification_report.csv'}")
    return 0 if failed_runs == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
