"""Unit tests for active-session worker idle metrics and CSV exporters."""

import csv
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rjdap.metrics import (
    RUN_SUMMARY_COLUMNS,
    TASK_DISTRIBUTION_COLUMNS,
    compute_percentile,
    export_run_summary_csv,
    export_task_distribution_csv,
    summarize_latencies,
)
from rjdap.protocol import (
    AckResultPayload,
    Flag,
    HeartbeatPayload,
    MessageType,
    RJDAPPacket,
    TaskDispatchPayload,
    WorkerJoinPayload,
    execute_task_computation,
)
from rjdap.server import CommandHubServer
from rjdap.worker import WorkerNodeClient


class TestWorkerActiveSessionIdleMetrics(unittest.TestCase):
    def test_idle_time_zero_when_no_tasks_received(self) -> None:
        worker = WorkerNodeClient(worker_id=1, server_host="127.0.0.1", server_port=9999)
        try:
            worker.started_at_ns = time.perf_counter_ns() - 500_000_000  # 500 ms ago
            summary = worker.get_summary()
            self.assertEqual(summary["active_session_ms"], 0.0)
            self.assertEqual(summary["worker_idle_time_ms"], 0.0)
            self.assertGreaterEqual(float(summary["total_runtime_ms"]), 450.0)
        finally:
            worker.close()

    def test_idle_time_excludes_pre_dispatch_startup_wait(self) -> None:
        worker = WorkerNodeClient(worker_id=1, server_host="127.0.0.1", server_port=9999)
        try:
            # Simulate worker sitting idle for 500 ms BEFORE first task dispatch
            worker.started_at_ns = time.perf_counter_ns() - 500_000_000

            dispatch = TaskDispatchPayload(range_start=0, range_end=32, target_prefix=0x00, seed=42)
            disp_pkt = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.NONE,
                worker_id=1,
                task_id=1,
                attempt_num=1,
                fence_token=1,
                payload=dispatch.pack(),
            )
            worker.handle_datagram(disp_pkt.to_bytes(), ("127.0.0.1", 9999))

            # Wait ~30 ms during the active session before receiving SHUTDOWN
            time.sleep(0.03)
            shutdown_pkt = RJDAPPacket(
                msg_type=MessageType.HEARTBEAT,
                flags=Flag.SHUTDOWN,
                worker_id=1,
                task_id=0,
                attempt_num=0,
                fence_token=0,
                payload=HeartbeatPayload(timestamp_ms=0).pack(),
            )
            worker.handle_datagram(shutdown_pkt.to_bytes(), ("127.0.0.1", 9999))

            summary = worker.get_summary()
            active_ms = float(summary["active_session_ms"])
            idle_ms = float(summary["worker_idle_time_ms"])
            compute_ms = float(summary["compute_time_ms"])
            total_ms = float(summary["total_runtime_ms"])

            # Total runtime includes the 500 ms startup wait, active_session_ms does not
            self.assertGreaterEqual(total_ms, 500.0)
            self.assertLess(active_ms, 200.0)
            self.assertGreaterEqual(active_ms, 20.0)
            self.assertAlmostEqual(idle_ms, max(0.0, active_ms - compute_ms), delta=0.05)
            self.assertLess(idle_ms, 200.0)
        finally:
            worker.close()

    def test_idle_time_falls_back_to_last_active_when_shutdown_missed(self) -> None:
        worker = WorkerNodeClient(worker_id=2, server_host="127.0.0.1", server_port=9999)
        try:
            worker.started_at_ns = time.perf_counter_ns() - 300_000_000

            dispatch = TaskDispatchPayload(range_start=0, range_end=32, target_prefix=0x00, seed=7)
            disp_pkt = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.NONE,
                worker_id=2,
                task_id=1,
                attempt_num=1,
                fence_token=1,
                payload=dispatch.pack(),
            )
            worker.handle_datagram(disp_pkt.to_bytes(), ("127.0.0.1", 9999))

            ack_pkt = RJDAPPacket(
                msg_type=MessageType.ACK_RESULT,
                flags=Flag.ACK | Flag.COMMITTED,
                worker_id=2,
                task_id=1,
                attempt_num=1,
                fence_token=1,
                payload=AckResultPayload(status_code=0, committed_worker_id=2).pack(),
            )
            worker.handle_datagram(ack_pkt.to_bytes(), ("127.0.0.1", 9999))

            # Simulate lost SHUTDOWN causing a 150 ms post-session delay before summary is read
            time.sleep(0.15)
            summary = worker.get_summary()

            # Active session should end at last_active_ns (ACK), not 150 ms later
            self.assertLess(float(summary["active_session_ms"]), 50.0)
            self.assertLess(float(summary["worker_idle_time_ms"]), 50.0)
        finally:
            worker.close()


class TestMetricsAndCSVExporters(unittest.TestCase):
    def test_percentiles_and_latency_summary(self) -> None:
        self.assertEqual(compute_percentile([], 50.0), 0.0)
        self.assertEqual(compute_percentile([10.0], 95.0), 10.0)
        self.assertAlmostEqual(compute_percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50.0), 3.0)
        self.assertAlmostEqual(compute_percentile([1.0, 2.0, 3.0, 4.0, 5.0], 95.0), 4.8)

        stats = summarize_latencies([2.0, 4.0, 6.0, 8.0])
        self.assertEqual(stats["mean_task_latency_ms"], 5.0)
        self.assertEqual(stats["p50_task_latency_ms"], 5.0)
        self.assertEqual(stats["max_task_latency_ms"], 8.0)

    def test_run_summary_csv_export_and_append(self) -> None:
        server_summary = {
            "total_tasks": 100,
            "committed_tasks": 100,
            "min_workers": 2,
            "registered_workers": 2,
            "timeout_ms": 200,
            "range_size": 64,
            "seed": 2026,
            "total_completion_time_ms": 50.0,
            "throughput_tasks_per_sec": 2000.0,
            "reassigned_task_count": 1,
            "duplicate_results_dropped": 2,
            "stale_results_fenced": 1,
            "malformed_packets_dropped": 0,
            "mean_task_latency_ms": 1.5,
            "p50_task_latency_ms": 1.2,
            "p95_task_latency_ms": 3.0,
            "p99_task_latency_ms": 4.5,
            "max_task_latency_ms": 5.0,
            "packets_tx": 204,
            "packets_rx": 205,
            "bytes_tx": 6000,
            "bytes_rx": 6100,
        }
        worker_summaries = [
            {
                "worker_id": 1,
                "tasks_executed": 52,
                "result_retransmissions": 1,
                "compute_time_ms": 10.0,
                "active_session_ms": 50.0,
                "worker_idle_time_ms": 40.0,
            },
            {
                "worker_id": 2,
                "tasks_executed": 49,
                "result_retransmissions": 0,
                "compute_time_ms": 10.0,
                "active_session_ms": 50.0,
                "worker_idle_time_ms": 40.0,
            },
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "runs.csv"
            export_run_summary_csv(
                csv_path,
                server_summary,
                worker_summaries,
                run_id="run_1",
                scenario="loss_10pct",
                timestamp_utc="2026-11-24T12:00:00Z",
                append=True,
            )
            export_run_summary_csv(
                csv_path,
                server_summary,
                worker_summaries,
                run_id="run_2",
                scenario="loss_10pct",
                timestamp_utc="2026-11-24T12:01:00Z",
                append=True,
            )

            with open(csv_path, newline="", encoding="utf-8") as fh:
                reader = csv.DictReader(fh)
                self.assertEqual(tuple(reader.fieldnames or ()), RUN_SUMMARY_COLUMNS)
                rows = list(reader)

            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["run_id"], "run_1")
            self.assertEqual(rows[1]["run_id"], "run_2")
            self.assertEqual(rows[0]["total_physical_executions"], "101")
            self.assertEqual(rows[0]["total_result_retransmissions"], "1")
            self.assertEqual(float(rows[0]["mean_worker_idle_time_ms"]), 40.0)
            self.assertEqual(float(rows[0]["worker_utilization_pct"]), 20.0)

    def test_server_task_distribution_csv_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_csv = Path(tmpdir) / "tasks.csv"
            hub = CommandHubServer(
                host="127.0.0.1",
                port=0,
                total_tasks=2,
                min_workers=1,
                timeout_ms=200,
                seed=99,
                run_id="unit_1",
                scenario="test_scenario",
            )
            try:
                join_pkt = RJDAPPacket(
                    msg_type=MessageType.WORKER_JOIN,
                    flags=Flag.SYN,
                    worker_id=1,
                    task_id=0,
                    attempt_num=0,
                    fence_token=0,
                    payload=WorkerJoinPayload(1, 1, 50001).pack(),
                )
                hub.handle_datagram(join_pkt.to_bytes(), ("127.0.0.1", 50001))

                # Commit task 1 on first attempt
                task1 = hub.tasks[1]
                res1 = execute_task_computation(1, task1.dispatch_payload)
                hub.handle_datagram(
                    RJDAPPacket(
                        msg_type=MessageType.TASK_RESULT,
                        flags=Flag.NONE,
                        worker_id=1,
                        task_id=1,
                        attempt_num=1,
                        fence_token=1,
                        payload=res1.pack(),
                    ).to_bytes(),
                    ("127.0.0.1", 50001),
                )

                # Simulate reassignment for task 2 (attempt=2, fence=2)
                task2 = hub.tasks[2]
                first_t2 = task2.first_dispatched_at
                self.assertIsNotNone(first_t2)
                task2.attempt_num = 2
                task2.fence_token = 2
                time.sleep(0.01)
                task2.dispatched_at = time.perf_counter()

                res2 = execute_task_computation(2, task2.dispatch_payload)
                hub.handle_datagram(
                    RJDAPPacket(
                        msg_type=MessageType.TASK_RESULT,
                        flags=Flag.NONE,
                        worker_id=1,
                        task_id=2,
                        attempt_num=2,
                        fence_token=2,
                        payload=res2.pack(),
                    ).to_bytes(),
                    ("127.0.0.1", 50001),
                )

                records = hub.get_task_records()
                export_task_distribution_csv(
                    tasks_csv,
                    records,
                    run_id="unit_1",
                    scenario="test_scenario",
                    append=False,
                )

                with open(tasks_csv, newline="", encoding="utf-8") as fh:
                    reader = csv.DictReader(fh)
                    self.assertEqual(tuple(reader.fieldnames or ()), TASK_DISTRIBUTION_COLUMNS)
                    rows = list(reader)

                self.assertEqual(len(rows), 2)
                self.assertEqual(rows[0]["task_id"], "1")
                self.assertEqual(rows[0]["was_reassigned"], "0")
                self.assertEqual(rows[1]["task_id"], "2")
                self.assertEqual(rows[1]["was_reassigned"], "1")
                self.assertEqual(rows[1]["attempt_num"], "2")
                self.assertGreater(
                    float(rows[1]["task_latency_ms"]),
                    float(rows[1]["final_attempt_latency_ms"]),
                )
                self.assertTrue(rows[0]["digest_head"].startswith("0x"))
            finally:
                hub.close()

    def test_standalone_server_summary_csv_populates_worker_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            summary_csv = Path(tmpdir) / "run_summary.csv"
            addr = ("127.0.0.1", 50002)
            hub = CommandHubServer(
                host="127.0.0.1",
                port=0,
                total_tasks=2,
                min_workers=1,
                timeout_ms=200,
                seed=99,
                summary_csv_path=summary_csv,
                shutdown_linger_ms=0,
                run_id="standalone_1",
                scenario="loss",
            )
            try:
                join_pkt = RJDAPPacket(
                    msg_type=MessageType.WORKER_JOIN,
                    flags=Flag.SYN,
                    worker_id=1,
                    task_id=0,
                    attempt_num=0,
                    fence_token=0,
                    payload=WorkerJoinPayload(1, 1, addr[1]).pack(),
                )
                hub.handle_datagram(join_pkt.to_bytes(), addr)

                for tid, flags in ((1, Flag.NONE), (2, Flag.RETRANSMIT)):
                    task = hub.tasks[tid]
                    res = execute_task_computation(tid, task.dispatch_payload)
                    hub.handle_datagram(
                        RJDAPPacket(
                            msg_type=MessageType.TASK_RESULT,
                            flags=flags,
                            worker_id=1,
                            task_id=tid,
                            attempt_num=task.attempt_num,
                            fence_token=task.fence_token,
                            payload=res.pack(),
                        ).to_bytes(),
                        addr,
                    )

                hub.run_until_complete(max_runtime_sec=0.5)
            finally:
                hub.close()

            with open(summary_csv, newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))

            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["total_physical_executions"], "2")
            self.assertEqual(row["total_result_retransmissions"], "1")
            for col in (
                "mean_worker_compute_time_ms",
                "mean_worker_idle_time_ms",
                "mean_worker_active_session_ms",
                "worker_utilization_pct",
            ):
                self.assertNotEqual(row[col], "")
                self.assertGreaterEqual(float(row[col]), 0.0)


if __name__ == "__main__":
    unittest.main()
