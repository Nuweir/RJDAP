"""Automated Baseline-Local test runner for RJDAP-LF v1 (Phase 1)."""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from rjdap.metrics import export_run_summary_csv


def find_free_udp_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def run_baseline(
    num_workers: int = 4,
    total_tasks: int = 1000,
    timeout_ms: int = 200,
    range_size: int = 64,
    seed: int = 2026,
    max_wait_sec: float = 25.0,
    run_id: str = "baseline_1",
    scenario: str = "baseline_local",
    summary_csv: Optional[Path] = None,
    tasks_csv: Optional[Path] = None,
    append_summary: bool = False,
) -> int:
    project_root = PROJECT_ROOT
    src_dir = project_root / "src"
    logs_dir = project_root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    # Clean previous baseline artifacts in logs/
    for old_file in logs_dir.glob("baseline_*"):
        if append_summary and summary_csv is not None and old_file.resolve() == summary_csv.resolve():
            continue
        try:
            old_file.unlink()
        except OSError:
            pass

    host = "127.0.0.1"
    port = find_free_udp_port(host)

    server_log = logs_dir / "baseline_server.log"
    server_summary_file = logs_dir / "baseline_server_summary.json"
    summary_csv_file = summary_csv or (logs_dir / "baseline_run_summary.csv")
    tasks_csv_file = tasks_csv or (logs_dir / "baseline_tasks.csv")

    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{src_dir}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(src_dir)
    )

    server_cmd = [
        sys.executable,
        "-m",
        "rjdap.server",
        "--host",
        host,
        "--port",
        str(port),
        "--tasks",
        str(total_tasks),
        "--min-workers",
        str(num_workers),
        "--timeout-ms",
        str(timeout_ms),
        "--range-size",
        str(range_size),
        "--seed",
        str(seed),
        "--max-runtime",
        str(max_wait_sec),
        "--log-file",
        str(server_log),
        "--summary-file",
        str(server_summary_file),
        "--tasks-csv",
        str(tasks_csv_file),
        "--run-id",
        run_id,
        "--scenario",
        scenario,
    ]

    print("======================================================================")
    print("RJDAP-LF v1 - Automated Baseline (LAN / Localhost) Verification")
    print("======================================================================")
    print(f"Topology     : 1 Command Hub ({host}:{port}) + {num_workers} UDP Worker Nodes")
    print(f"Workload     : {total_tasks} deterministic tasks (seed={seed}, range_size={range_size})")
    print(f"Logs Dir     : {logs_dir}")
    print("----------------------------------------------------------------------")

    server_proc: Optional[subprocess.Popen[str]] = None
    worker_procs: list[tuple[int, subprocess.Popen[str], Path, Path]] = []

    try:
        server_proc = subprocess.Popen(
            server_cmd,
            cwd=str(project_root),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        # Allow server socket to bind before starting workers
        time.sleep(0.15)

        for wid in range(1, num_workers + 1):
            w_log = logs_dir / f"baseline_worker_{wid}.log"
            w_sum = logs_dir / f"baseline_worker_{wid}_summary.json"
            w_cmd = [
                sys.executable,
                "-m",
                "rjdap.worker",
                "--worker-id",
                str(wid),
                "--server-host",
                host,
                "--server-port",
                str(port),
                "--retransmit-ms",
                "100",
                "--heartbeat-ms",
                "500",
                "--max-runtime",
                str(max_wait_sec),
                "--log-file",
                str(w_log),
                "--summary-file",
                str(w_sum),
            ]
            p = subprocess.Popen(
                w_cmd,
                cwd=str(project_root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            worker_procs.append((wid, p, w_log, w_sum))

        server_out, _ = server_proc.communicate(timeout=max_wait_sec + 5.0)
        if server_out:
            for line in server_out.strip().splitlines():
                print(f"  {line}")

        for wid, p, _, _ in worker_procs:
            try:
                w_out, _ = p.communicate(timeout=5.0)
                if w_out:
                    for line in w_out.strip().splitlines():
                        print(f"  {line}")
            except subprocess.TimeoutExpired:
                p.kill()
                p.communicate()

    except Exception as exc:
        print(f"[FAIL] Exception during baseline orchestration: {exc}", file=sys.stderr)
        return 1
    finally:
        if server_proc is not None and server_proc.poll() is None:
            server_proc.terminate()
            try:
                server_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                server_proc.kill()

        for _, p, _, _ in worker_procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    p.kill()

    # Verification checks
    failures: list[str] = []

    if server_proc is None or server_proc.returncode != 0:
        failures.append(
            f"Server process exited with non-zero status: "
            f"{None if server_proc is None else server_proc.returncode}"
        )

    if not server_summary_file.exists():
        failures.append("Server summary JSON file was not generated.")
        server_summary = {}
    else:
        server_summary = json.loads(server_summary_file.read_text(encoding="utf-8"))

    committed = int(server_summary.get("committed_tasks", 0))
    registered = int(server_summary.get("registered_workers", 0))
    duplicates = int(server_summary.get("duplicate_results_dropped", -1))
    malformed = int(server_summary.get("malformed_packets_dropped", -1))
    reassigned = int(server_summary.get("reassigned_task_count", -1))
    completion_ms = float(server_summary.get("total_completion_time_ms", 0.0))

    if committed != total_tasks:
        failures.append(f"Committed tasks ({committed}) != expected total_tasks ({total_tasks}).")
    if registered < num_workers:
        failures.append(f"Registered workers ({registered}) < required ({num_workers}).")
    if duplicates != 0:
        failures.append(f"Duplicate results recorded in baseline LAN run: {duplicates} (expected 0).")
    if malformed != 0:
        failures.append(f"Malformed packets detected: {malformed} (expected 0).")
    if not server_log.exists() or server_log.stat().st_size == 0:
        failures.append("Server packet log is missing or empty.")

    total_worker_executed = 0
    worker_summaries: list[dict[str, Any]] = []
    for wid, p, w_log, w_sum in worker_procs:
        if p.returncode != 0:
            failures.append(f"Worker {wid} exited with code {p.returncode}.")
        if not w_log.exists() or w_log.stat().st_size == 0:
            failures.append(f"Worker {wid} packet log is missing or empty.")
        if not w_sum.exists():
            failures.append(f"Worker {wid} summary JSON is missing.")
        else:
            ws = json.loads(w_sum.read_text(encoding="utf-8"))
            worker_summaries.append(ws)
            exec_cnt = int(ws.get("tasks_executed", 0))
            total_worker_executed += exec_cnt
            if exec_cnt <= 0:
                failures.append(f"Worker {wid} executed 0 tasks.")
            if int(ws.get("malformed_packets_dropped", 0)) != 0:
                failures.append(f"Worker {wid} dropped malformed packets.")

    if server_summary:
        export_run_summary_csv(
            summary_csv_file,
            server_summary,
            worker_summaries,
            run_id=run_id,
            scenario=scenario,
            append=append_summary,
        )

    if not summary_csv_file.exists() or summary_csv_file.stat().st_size == 0:
        failures.append("Per-run summary CSV was not generated.")
    if not tasks_csv_file.exists() or tasks_csv_file.stat().st_size == 0:
        failures.append("Per-task distribution CSV was not generated.")

    if total_worker_executed != total_tasks:
        failures.append(
            f"Sum of physical worker executions ({total_worker_executed}) != {total_tasks} "
            "(zero duplicate executions required on unimpaired baseline LAN)."
        )

    mean_idle_ms = (
        sum(float(ws.get("worker_idle_time_ms", 0.0)) for ws in worker_summaries) / len(worker_summaries)
        if worker_summaries
        else 0.0
    )

    print("----------------------------------------------------------------------")
    print(f"Committed Tasks          : {committed} / {total_tasks}")
    print(f"Physical Executions      : {total_worker_executed}")
    print(f"Registered Workers       : {registered}")
    print(f"Total Completion Time    : {completion_ms:.3f} ms")
    print(f"Mean Worker Idle Time    : {mean_idle_ms:.3f} ms")
    print(f"Reassigned Task Count    : {reassigned}")
    print(f"Duplicate Results Dropped: {duplicates}")
    print(f"Malformed Packets Dropped: {malformed}")
    print(f"Run Summary CSV          : {summary_csv_file}")
    print(f"Task Distribution CSV    : {tasks_csv_file}")
    print("----------------------------------------------------------------------")

    if failures:
        print("BASELINE TEST RESULT: FAIL")
        for item in failures:
            print(f"  - {item}")
        return 1

    print("BASELINE TEST RESULT: PASS (All 1,000 tasks completed with zero duplicates)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run automated RJDAP-LF v1 Baseline-Local test")
    parser.add_argument("--workers", type=int, default=4, help="Number of concurrent workers (default: 4)")
    parser.add_argument("--tasks", type=int, default=1000, help="Number of tasks in queue (default: 1000)")
    parser.add_argument("--timeout-ms", type=int, default=200, help="Server timeout in ms (default: 200)")
    parser.add_argument("--run-id", default="baseline_1", help="Run identifier for CSV export")
    parser.add_argument("--scenario", default="baseline_local", help="Scenario label for CSV export")
    parser.add_argument("--summary-csv", type=Path, default=None, help="Per-run summary CSV path")
    parser.add_argument("--tasks-csv", type=Path, default=None, help="Per-task distribution CSV path")
    parser.add_argument(
        "--append-summary",
        action="store_true",
        help="Append row to summary CSV instead of overwriting",
    )
    args = parser.parse_args()
    return run_baseline(
        num_workers=args.workers,
        total_tasks=args.tasks,
        timeout_ms=args.timeout_ms,
        run_id=args.run_id,
        scenario=args.scenario,
        summary_csv=args.summary_csv,
        tasks_csv=args.tasks_csv,
        append_summary=args.append_summary,
    )


if __name__ == "__main__":
    sys.exit(main())
