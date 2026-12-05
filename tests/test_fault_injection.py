"""Cross-platform UDP fault-injection integration suite for RJDAP-LF v1 (P2-09)."""

from __future__ import annotations

import heapq
import random
import selectors
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rjdap.protocol import MAX_DATAGRAM_SIZE
from rjdap.server import CommandHubServer, WorkerState
from rjdap.worker import WorkerNodeClient


# ==============================================================================
# Deterministic UDP Impairment Proxy
# ==============================================================================


class UDPImpairmentProxy:
    """Thread-safe loopback UDP proxy injecting seeded packet loss and directional delay."""

    def __init__(
        self,
        server_addr: tuple[str, int],
        *,
        seed: int = 2026,
        inbound_loss_rate: float = 0.0,
        outbound_loss_rate: float = 0.0,
        inbound_delay_sec: float = 0.0,
        outbound_delay_sec: float = 0.0,
    ) -> None:
        self.server_addr = server_addr
        self.rng = random.Random(seed)
        self.inbound_loss_rate = inbound_loss_rate
        self.outbound_loss_rate = outbound_loss_rate
        self.inbound_delay_sec = inbound_delay_sec
        self.outbound_delay_sec = outbound_delay_sec

        self._selector = selectors.DefaultSelector()
        self._entry_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._entry_sock.bind(("127.0.0.1", 0))
        self._entry_sock.setblocking(False)
        self.listen_addr: tuple[str, int] = self._entry_sock.getsockname()
        self._selector.register(self._entry_sock, selectors.EVENT_READ, data=None)

        self._worker_to_uplink: dict[tuple[str, int], socket.socket] = {}
        self._uplink_to_worker: dict[socket.socket, tuple[str, int]] = {}
        self._delayed_heap: list[tuple[float, int, socket.socket, bytes, tuple[str, int]]] = []
        self._seq = 0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        self.packets_forwarded = 0
        self.packets_dropped = 0
        self.packets_delayed = 0

    def __enter__(self) -> UDPImpairmentProxy:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run_loop, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        self._selector.close()
        for sock in [self._entry_sock, *self._worker_to_uplink.values()]:
            try:
                sock.close()
            except OSError:
                pass

    def _get_or_create_uplink(self, worker_addr: tuple[str, int]) -> socket.socket:
        uplink = self._worker_to_uplink.get(worker_addr)
        if uplink is not None:
            return uplink
        uplink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        uplink.bind(("127.0.0.1", 0))
        uplink.setblocking(False)
        self._worker_to_uplink[worker_addr] = uplink
        self._uplink_to_worker[uplink] = worker_addr
        self._selector.register(uplink, selectors.EVENT_READ, data=worker_addr)
        return uplink

    def _transmit(self, sock: socket.socket, raw: bytes, dst: tuple[str, int]) -> None:
        try:
            sock.sendto(raw, dst)
            self.packets_forwarded += 1
        except OSError:
            pass

    def _schedule_or_send(
        self,
        sock: socket.socket,
        raw: bytes,
        dst: tuple[str, int],
        loss_rate: float,
        delay_sec: float,
    ) -> None:
        if loss_rate > 0.0 and self.rng.random() < loss_rate:
            self.packets_dropped += 1
            return
        if delay_sec > 0.0:
            self._seq += 1
            self.packets_delayed += 1
            due_at = time.monotonic() + delay_sec
            heapq.heappush(self._delayed_heap, (due_at, self._seq, sock, raw, dst))
            return
        self._transmit(sock, raw, dst)

    def _flush_due_packets(self) -> float:
        now = time.monotonic()
        while self._delayed_heap and self._delayed_heap[0][0] <= now:
            _due, _seq, sock, raw, dst = heapq.heappop(self._delayed_heap)
            self._transmit(sock, raw, dst)
        if self._delayed_heap:
            return max(0.0, min(0.005, self._delayed_heap[0][0] - time.monotonic()))
        return 0.005

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            wait_sec = self._flush_due_packets()
            try:
                events = self._selector.select(timeout=wait_sec)
            except OSError:
                break

            for key, _mask in events:
                sock = key.fileobj
                assert isinstance(sock, socket.socket)
                try:
                    raw, src = sock.recvfrom(MAX_DATAGRAM_SIZE + 64)
                except OSError:
                    continue

                if key.data is None:
                    uplink = self._get_or_create_uplink(src)
                    self._schedule_or_send(
                        uplink,
                        raw,
                        self.server_addr,
                        self.inbound_loss_rate,
                        self.inbound_delay_sec,
                    )
                else:
                    worker_addr = key.data
                    self._schedule_or_send(
                        self._entry_sock,
                        raw,
                        worker_addr,
                        self.outbound_loss_rate,
                        self.outbound_delay_sec,
                    )
            self._flush_due_packets()


# ==============================================================================
# Four-Worker Fault-Injection Integration Suite
# ==============================================================================


class TestUDPFaultInjectionIntegration(unittest.TestCase):
    """Cross-platform 4-worker UDP integration tests for all RJDAP scenarios."""

    def _run_proxied_session(
        self,
        *,
        total_tasks: int,
        range_size: int = 8,
        timeout_ms: int = 200,
        worker_dead_ms: int = 1500,
        shutdown_linger_ms: int = 80,
        retransmit_ms: int = 100,
        heartbeat_ms: int = 250,
        max_retransmissions: int = 8,
        max_runtime_sec: float = 8.0,
        seed: int = 2026,
        inbound_loss_rate: float = 0.0,
        outbound_loss_rate: float = 0.0,
        outbound_delay_sec: float = 0.0,
        crash_hook: Optional[
            Callable[[CommandHubServer, list[WorkerNodeClient], list[threading.Thread]], None]
        ] = None,
    ) -> tuple[dict[str, Any], dict[int, dict[str, Any]], dict[str, int]]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hub = CommandHubServer(
                host="127.0.0.1",
                port=0,
                total_tasks=total_tasks,
                min_workers=4,
                timeout_ms=timeout_ms,
                worker_dead_ms=worker_dead_ms,
                range_size=range_size,
                seed=seed,
                log_path=root / "server.log",
                summary_csv_path=root / "run_summary.csv",
                tasks_csv_path=root / "tasks.csv",
                shutdown_linger_ms=shutdown_linger_ms,
                scenario="fault_injection",
            )
            server_result: dict[str, Any] = {}
            worker_results: dict[int, dict[str, Any]] = {}

            with UDPImpairmentProxy(
                hub.bound_address,
                seed=seed,
                inbound_loss_rate=inbound_loss_rate,
                outbound_loss_rate=outbound_loss_rate,
                outbound_delay_sec=outbound_delay_sec,
            ) as proxy:
                workers = [
                    WorkerNodeClient(
                        worker_id=wid,
                        server_host=proxy.listen_addr[0],
                        server_port=proxy.listen_addr[1],
                        retransmit_ms=retransmit_ms,
                        heartbeat_ms=heartbeat_ms,
                        max_retransmissions=max_retransmissions,
                        log_path=root / f"worker_{wid}.log",
                    )
                    for wid in range(1, 5)
                ]

                def run_server() -> None:
                    server_result.update(hub.run_until_complete(max_runtime_sec=max_runtime_sec))

                def run_worker(worker: WorkerNodeClient) -> None:
                    worker_results[worker.worker_id] = worker.run(max_runtime_sec=max_runtime_sec)

                server_thread = threading.Thread(target=run_server, daemon=True)
                worker_threads = [
                    threading.Thread(target=run_worker, args=(w,), daemon=True) for w in workers
                ]
                server_thread.start()
                for t in worker_threads:
                    t.start()

                if crash_hook is not None:
                    crash_hook(hub, workers, worker_threads)

                server_thread.join(timeout=max_runtime_sec + 2.0)
                deadline = time.monotonic() + 1.0
                for t in worker_threads:
                    remaining = max(0.05, deadline - time.monotonic())
                    t.join(timeout=remaining)
                for w in workers:
                    w.should_stop = True
                for t in worker_threads:
                    t.join(timeout=1.0)

                proxy_stats = {
                    "forwarded": proxy.packets_forwarded,
                    "dropped": proxy.packets_dropped,
                    "delayed": proxy.packets_delayed,
                }
            return server_result, worker_results, proxy_stats

    def test_baseline_four_workers_zero_duplicates(self) -> None:
        server, workers, proxy = self._run_proxied_session(total_tasks=60)
        self.assertEqual(server["committed_tasks"], 60)
        self.assertEqual(server["registered_workers"], 4)
        self.assertEqual(server["reassigned_task_count"], 0)
        self.assertEqual(server["duplicate_results_dropped"], 0)
        self.assertEqual(server["malformed_packets_dropped"], 0)
        self.assertEqual(proxy["dropped"], 0)
        self.assertEqual(sum(w["tasks_executed"] for w in workers.values()), 60)
        self.assertTrue(all(w["registered"] and w["tasks_executed"] > 0 for w in workers.values()))

    def test_worker_crash_reassigns_and_completes_all_tasks(self) -> None:
        def kill_worker_one(
            hub: CommandHubServer,
            workers: list[WorkerNodeClient],
            worker_threads: list[threading.Thread],
        ) -> None:
            w1 = workers[0]
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if w1.tasks_executed >= 4 and len(hub.committed_ledger) < 60:
                    break
                time.sleep(0.005)
            w1.should_stop = True
            worker_threads[0].join(timeout=1.0)

        server, workers, _proxy = self._run_proxied_session(
            total_tasks=80,
            range_size=64,
            timeout_ms=50,
            worker_dead_ms=110,
            retransmit_ms=30,
            heartbeat_ms=30,
            shutdown_linger_ms=60,
            outbound_delay_sec=0.010,
            crash_hook=kill_worker_one,
        )
        self.assertEqual(server["committed_tasks"], 80)
        self.assertGreaterEqual(server["reassigned_task_count"], 1)
        self.assertEqual(server["per_worker_state"]["1"], WorkerState.DEAD.value)
        self.assertEqual(
            sum(server["per_worker_completed"][str(wid)] for wid in (2, 3, 4)),
            80 - server["per_worker_completed"]["1"],
        )
        self.assertTrue(all(workers[wid]["registered"] for wid in (2, 3, 4)))

    def test_severe_ten_percent_loss_suppresses_duplicates(self) -> None:
        server, workers, proxy = self._run_proxied_session(
            total_tasks=120,
            timeout_ms=80,
            worker_dead_ms=1000,
            retransmit_ms=30,
            heartbeat_ms=150,
            shutdown_linger_ms=150,
            seed=2026,
            inbound_loss_rate=0.10,
            outbound_loss_rate=0.10,
        )
        self.assertEqual(server["committed_tasks"], 120)
        self.assertEqual(server["malformed_packets_dropped"], 0)
        self.assertGreaterEqual(proxy["dropped"], 1)
        self.assertGreaterEqual(server["duplicate_results_dropped"], 1)
        self.assertGreaterEqual(sum(w["result_retransmissions"] for w in workers.values()), 1)

    def test_delayed_server_outbound_acks_150ms_without_crash_or_abandon(self) -> None:
        server, workers, proxy = self._run_proxied_session(
            total_tasks=16,
            timeout_ms=220,
            worker_dead_ms=1500,
            retransmit_ms=100,
            heartbeat_ms=250,
            max_retransmissions=8,
            shutdown_linger_ms=250,
            outbound_delay_sec=0.150,
        )
        self.assertEqual(server["committed_tasks"], 16)
        self.assertEqual(server["malformed_packets_dropped"], 0)
        self.assertGreaterEqual(proxy["delayed"], 16)
        self.assertTrue(all(w["abandoned_results"] == 0 for w in workers.values()))
        self.assertGreaterEqual(sum(w["result_retransmissions"] for w in workers.values()), 1)


if __name__ == "__main__":
    unittest.main()
