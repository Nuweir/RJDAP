"""Regression tests for Phase 2 server scheduling, crash recovery, bounded retries, and symmetric fragmentation."""

import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rjdap.protocol import (
    MAX_ATTEMPT_NUM,
    MAX_FENCE_TOKEN,
    AckResultPayload,
    Flag,
    HeartbeatPayload,
    MessageType,
    RJDAPPacket,
    TaskDispatchPayload,
    TaskResultPayload,
    WorkerJoinPayload,
    execute_task_computation,
    fragment_payload,
)
from rjdap.server import CommandHubServer, TaskState, WorkerState, parse_args
from rjdap.worker import PendingResultEntry, WorkerNodeClient


# ==============================================================================
# Test Doubles
# ==============================================================================


class _ScriptedSocket:
    def __init__(self, recv_effects=None, send_effects=None):
        self.recv_effects = list(recv_effects or [])
        self.send_effects = list(send_effects or [])
        self.sent = []

    def sendto(self, raw, addr):
        if self.send_effects:
            effect = self.send_effects.pop(0)
            if isinstance(effect, BaseException):
                raise effect
        self.sent.append((raw, addr))
        return len(raw)

    def recvfrom(self, nbytes):
        if self.recv_effects:
            effect = self.recv_effects.pop(0)
            if isinstance(effect, BaseException):
                raise effect
            return effect
        raise socket.timeout()

    def close(self):
        pass


# ==============================================================================
# Phase 2 Reliability Suite
# ==============================================================================


class TestPhase2Reliability(unittest.TestCase):
    def _join_pkt(self, worker_id: int, port: int) -> bytes:
        return RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN,
            worker_id=worker_id,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=WorkerJoinPayload(1, 1, port).pack(),
        ).to_bytes()

    def test_worker_crash_reassigns_tail_tasks_without_livelock(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=12,
            min_workers=4,
            timeout_ms=30,
            seed=2026,
            shutdown_linger_ms=0,
        )
        try:
            addrs = {wid: ("127.0.0.1", 51000 + wid) for wid in (1, 2, 3, 4)}
            for wid, addr in addrs.items():
                hub.handle_datagram(self._join_pkt(wid, addr[1]), addr)

            rounds = 0
            while len(hub.committed_ledger) < hub.total_tasks and rounds < 30:
                rounds += 1
                progressed = False
                for wid in (2, 3, 4):
                    active_tid = hub.workers[wid].active_task_id
                    if active_tid is not None:
                        task = hub.tasks[active_tid]
                        res = execute_task_computation(active_tid, task.dispatch_payload)
                        pkt = RJDAPPacket(
                            msg_type=MessageType.TASK_RESULT,
                            flags=Flag.NONE,
                            worker_id=wid,
                            task_id=active_tid,
                            attempt_num=task.attempt_num,
                            fence_token=task.fence_token,
                            payload=res.pack(),
                        )
                        hub.handle_datagram(pkt.to_bytes(), addrs[wid])
                        progressed = True
                if not progressed:
                    time.sleep(0.035)
                    hub._check_timeouts()

            self.assertEqual(len(hub.committed_ledger), 12)
            self.assertGreaterEqual(hub.reassigned_task_count, 1)
            self.assertEqual(hub.workers[1].completed_count, 0)
            self.assertEqual(
                sum(hub.workers[w].completed_count for w in (2, 3, 4)),
                12,
            )
        finally:
            hub.close()

    def test_server_survives_connection_reset_on_send_and_recv(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=1,
            min_workers=1,
            timeout_ms=50,
            shutdown_linger_ms=0,
        )
        real_sock = hub.sock
        addr = ("127.0.0.1", 52001)
        join_raw = self._join_pkt(1, 52001)
        res = execute_task_computation(1, hub.tasks[1].dispatch_payload)
        res_raw = RJDAPPacket(
            msg_type=MessageType.TASK_RESULT,
            flags=Flag.NONE,
            worker_id=1,
            task_id=1,
            attempt_num=1,
            fence_token=1,
            payload=res.pack(),
        ).to_bytes()

        hub.sock = _ScriptedSocket(
            recv_effects=[
                ConnectionResetError(10054, "reset"),
                (join_raw, addr),
                (res_raw, addr),
            ],
            send_effects=[
                ConnectionResetError(10054, "reset"),
                None,
                None,
                None,
            ],
        )
        try:
            summary = hub.run_until_complete(max_runtime_sec=1.0)
            self.assertEqual(summary["committed_tasks"], 1)
            self.assertEqual(summary["socket_recv_errors"], 1)
            self.assertEqual(summary["socket_send_errors"], 1)
            self.assertEqual(summary["socket_errors_handled"], 2)
        finally:
            hub.sock = real_sock
            hub.close()

    def test_worker_bounded_retransmissions_and_backoff(self) -> None:
        worker = WorkerNodeClient(
            worker_id=1,
            server_host="127.0.0.1",
            server_port=9999,
            retransmit_ms=20,
            max_retransmissions=3,
            max_retransmit_ms=100,
        )
        real_sock = worker.sock
        fake_sock = _ScriptedSocket()
        worker.sock = fake_sock
        try:
            worker.registered = True
            worker.last_heartbeat_sent = time.monotonic() + 60.0
            worker.unacked_results[1] = PendingResultEntry(
                task_id=1,
                attempt_num=1,
                fence_token=1,
                result=TaskResultPayload(1, 2, 3, 4),
                last_sent_at=time.monotonic() - 1.0,
            )

            for _ in range(10):
                for entry in worker.unacked_results.values():
                    entry.last_sent_at = time.monotonic() - 1.0
                worker._check_timers()

            self.assertEqual(worker.result_retransmissions, 3)
            self.assertEqual(worker.abandoned_results, 1)
            self.assertNotIn(1, worker.unacked_results)
            self.assertEqual(len(fake_sock.sent), 3)
        finally:
            worker.sock = real_sock
            worker.close()
            real_sock.close()

    def test_stale_fence_ack_from_old_attempt_preserves_newer_pending_result(self) -> None:
        worker = WorkerNodeClient(worker_id=1, server_host="127.0.0.1", server_port=9999)
        try:
            worker.unacked_results[5] = PendingResultEntry(
                task_id=5,
                attempt_num=2,
                fence_token=2,
                result=TaskResultPayload(1, 2, 3, 4),
                last_sent_at=time.monotonic(),
            )
            old_stale_ack = RJDAPPacket(
                msg_type=MessageType.ACK_RESULT,
                flags=Flag.ACK | Flag.STALE_FENCE,
                worker_id=1,
                task_id=5,
                attempt_num=1,
                fence_token=2,
                payload=AckResultPayload(status_code=2, committed_worker_id=1).pack(),
            )
            worker.handle_datagram(old_stale_ack.to_bytes(), ("127.0.0.1", 9999))
            self.assertIn(5, worker.unacked_results)

            current_stale_ack = RJDAPPacket(
                msg_type=MessageType.ACK_RESULT,
                flags=Flag.ACK | Flag.STALE_FENCE,
                worker_id=1,
                task_id=5,
                attempt_num=2,
                fence_token=3,
                payload=AckResultPayload(status_code=2, committed_worker_id=2).pack(),
            )
            worker.handle_datagram(current_stale_ack.to_bytes(), ("127.0.0.1", 9999))
            self.assertNotIn(5, worker.unacked_results)
        finally:
            worker.close()

    def test_server_reassembles_fragmented_task_result_and_replies_shutdown_on_late_hb(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=1,
            min_workers=1,
            timeout_ms=200,
            shutdown_linger_ms=0,
        )
        real_sock = hub.sock
        fake_sock = _ScriptedSocket()
        hub.sock = fake_sock
        addr = ("127.0.0.1", 53001)
        try:
            hub.handle_datagram(self._join_pkt(1, 53001), addr)
            res = execute_task_computation(1, hub.tasks[1].dispatch_payload)
            frags = fragment_payload(
                msg_type=MessageType.TASK_RESULT,
                payload=res.pack() + b"r" * 600,
                worker_id=1,
                task_id=1,
                attempt_num=1,
                fence_token=1,
            )
            self.assertEqual(len(frags), 2)
            for frag in frags:
                hub.handle_datagram(frag.to_bytes(), addr)

            self.assertEqual(len(hub.committed_ledger), 1)
            self.assertEqual(hub.fragment_stats.messages_reassembled, 1)

            fake_sock.sent.clear()
            hb = RJDAPPacket(
                msg_type=MessageType.HEARTBEAT,
                flags=Flag.NONE,
                worker_id=1,
                task_id=0,
                attempt_num=0,
                fence_token=0,
                payload=HeartbeatPayload(timestamp_ms=100).pack(),
            )
            hub.handle_datagram(hb.to_bytes(), addr)
            self.assertEqual(len(fake_sock.sent), 1)
            reply = RJDAPPacket.from_bytes(fake_sock.sent[0][0])
            self.assertEqual(reply.msg_type, MessageType.HEARTBEAT)
            self.assertTrue(reply.flags & Flag.SHUTDOWN)
        finally:
            hub.sock = real_sock
            hub.close()

    # ==========================================================================
    # Worker Liveness, Eviction, and 8-Bit Saturation Guard
    # ==========================================================================

    def test_worker_liveness_states_and_heartbeat_timeout_eviction(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=4,
            min_workers=2,
            timeout_ms=500,
            worker_dead_ms=150,
            shutdown_linger_ms=0,
        )
        try:
            addr1 = ("127.0.0.1", 54001)
            addr2 = ("127.0.0.1", 54002)
            hub.handle_datagram(self._join_pkt(1, addr1[1]), addr1)
            hub.handle_datagram(self._join_pkt(2, addr2[1]), addr2)

            self.assertEqual(hub.workers[1].state, WorkerState.ALIVE)
            self.assertEqual(hub.workers[2].state, WorkerState.ALIVE)
            evicted_tid = hub.workers[1].active_task_id
            self.assertIsNotNone(evicted_tid)

            now = time.perf_counter()
            hub.workers[1].last_seen = now - 0.20
            hub.workers[2].last_seen = now

            w2_tid = hub.workers[2].active_task_id
            self.assertIsNotNone(w2_tid)
            w2_task = hub.tasks[w2_tid]
            w2_res = execute_task_computation(w2_tid, w2_task.dispatch_payload)
            hub.handle_datagram(
                RJDAPPacket(
                    msg_type=MessageType.TASK_RESULT,
                    flags=Flag.NONE,
                    worker_id=2,
                    task_id=w2_tid,
                    attempt_num=w2_task.attempt_num,
                    fence_token=w2_task.fence_token,
                    payload=w2_res.pack(),
                ).to_bytes(),
                addr2,
            )

            self.assertEqual(hub.workers[1].state, WorkerState.DEAD)
            self.assertIsNone(hub.workers[1].active_task_id)
            self.assertEqual(hub.dead_worker_evictions, 1)

            summary = hub.get_summary()
            self.assertEqual(summary["worker_dead_ms"], 150)
            self.assertEqual(summary["alive_workers"], 1)
            self.assertEqual(summary["dead_workers"], 1)
            self.assertEqual(summary["per_worker_state"], {"1": "DEAD", "2": "ALIVE"})
        finally:
            hub.close()

    def test_dead_workers_strictly_skipped_in_scheduling(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=3,
            min_workers=2,
            timeout_ms=50,
            worker_dead_ms=100,
            shutdown_linger_ms=0,
        )
        real_sock = hub.sock
        fake_sock = _ScriptedSocket()
        hub.sock = fake_sock
        try:
            addr1 = ("127.0.0.1", 55001)
            addr2 = ("127.0.0.1", 55002)
            hub.handle_datagram(self._join_pkt(1, addr1[1]), addr1)
            hub.handle_datagram(self._join_pkt(2, addr2[1]), addr2)

            expired_at = time.perf_counter() + 0.25
            fake_sock.sent.clear()
            hub._check_timeouts(now=expired_at)

            self.assertEqual(hub.workers[1].state, WorkerState.DEAD)
            self.assertEqual(hub.workers[2].state, WorkerState.DEAD)
            self.assertEqual(fake_sock.sent, [])
            self.assertTrue(all(t.state == TaskState.QUEUED for t in hub.tasks.values()))

            hb2 = RJDAPPacket(
                msg_type=MessageType.HEARTBEAT,
                flags=Flag.NONE,
                worker_id=2,
                task_id=0,
                attempt_num=0,
                fence_token=0,
                payload=HeartbeatPayload(timestamp_ms=250).pack(),
            )
            hub.handle_datagram(hb2.to_bytes(), addr2)

            self.assertEqual(hub.workers[1].state, WorkerState.DEAD)
            self.assertEqual(hub.workers[2].state, WorkerState.ALIVE)
            self.assertIsNone(hub.workers[1].active_task_id)
            self.assertIsNotNone(hub.workers[2].active_task_id)
            dispatched_targets = [
                dst
                for raw, dst in fake_sock.sent
                if RJDAPPacket.from_bytes(raw).msg_type == MessageType.TASK_DISPATCH
            ]
            self.assertEqual(dispatched_targets, [addr2])

            new_addr1 = ("127.0.0.1", 55101)
            hub.handle_datagram(self._join_pkt(1, new_addr1[1]), new_addr1)
            self.assertEqual(hub.workers[1].state, WorkerState.ALIVE)
            self.assertEqual(hub.workers[1].address, new_addr1)
            self.assertIsNotNone(hub.workers[1].active_task_id)
        finally:
            hub.sock = real_sock
            hub.close()

    def test_attempt_num_and_fence_token_255_saturation_guard(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=1,
            min_workers=2,
            timeout_ms=10,
            worker_dead_ms=60000,
            shutdown_linger_ms=0,
        )
        real_sock = hub.sock
        fake_sock = _ScriptedSocket()
        hub.sock = fake_sock
        try:
            addr1 = ("127.0.0.1", 56001)
            addr2 = ("127.0.0.1", 56002)
            hub.handle_datagram(self._join_pkt(1, addr1[1]), addr1)
            hub.handle_datagram(self._join_pkt(2, addr2[1]), addr2)

            task = hub.tasks[1]
            self.assertEqual(task.attempt_num, 1)
            self.assertEqual(task.fence_token, 1)

            sim_now = time.perf_counter()
            for _ in range(260):
                sim_now += 5.0
                hub.workers[1].last_seen = sim_now
                hub.workers[2].last_seen = sim_now
                hub._check_timeouts(now=sim_now)

            self.assertEqual(task.attempt_num, MAX_ATTEMPT_NUM)
            self.assertEqual(task.fence_token, MAX_FENCE_TOKEN)
            self.assertEqual(task.attempt_num, 255)
            self.assertEqual(task.fence_token, 255)
            self.assertEqual(hub.reassigned_task_count, 260)
            self.assertEqual(hub.saturation_guard_hits, 6)

            active_wid = task.assigned_worker
            stale_wid = 2 if active_wid == 1 else 1
            stale_addr = addr2 if stale_wid == 2 else addr1
            active_addr = addr1 if active_wid == 1 else addr2

            res = execute_task_computation(1, task.dispatch_payload)
            stale_pkt = RJDAPPacket(
                msg_type=MessageType.TASK_RESULT,
                flags=Flag.RETRANSMIT,
                worker_id=stale_wid,
                task_id=1,
                attempt_num=255,
                fence_token=255,
                payload=res.pack(),
            )
            hub.handle_datagram(stale_pkt.to_bytes(), stale_addr)
            self.assertNotIn(1, hub.committed_ledger)
            self.assertEqual(hub.stale_results_fenced, 1)

            valid_pkt = RJDAPPacket(
                msg_type=MessageType.TASK_RESULT,
                flags=Flag.RETRANSMIT,
                worker_id=active_wid,
                task_id=1,
                attempt_num=255,
                fence_token=255,
                payload=res.pack(),
            )
            hub.handle_datagram(valid_pkt.to_bytes(), active_addr)
            self.assertIn(1, hub.committed_ledger)
            self.assertEqual(hub.committed_ledger[1].attempt_num, 255)
            self.assertEqual(hub.committed_ledger[1].fence_token, 255)
        finally:
            hub.sock = real_sock
            hub.close()

    def test_cli_worker_dead_ms_option(self) -> None:
        default_args = parse_args([])
        self.assertEqual(default_args.worker_dead_ms, 1500)

        custom_args = parse_args(["--worker-dead-ms", "750", "--timeout-ms", "120"])
        self.assertEqual(custom_args.worker_dead_ms, 750)
        self.assertEqual(custom_args.timeout_ms, 120)

    def test_server_rx_log_matches_malformed_counter_on_payload_and_type_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "server.log"
            hub = CommandHubServer(
                host="127.0.0.1",
                port=0,
                total_tasks=1,
                min_workers=1,
                log_path=log_path,
                shutdown_linger_ms=0,
            )
            addr = ("127.0.0.1", 57001)
            try:
                bad_pkts = [
                    # worker_id=0 on WORKER_JOIN
                    RJDAPPacket(
                        msg_type=MessageType.WORKER_JOIN,
                        flags=Flag.SYN,
                        worker_id=0,
                        task_id=0,
                        attempt_num=0,
                        fence_token=0,
                        payload=WorkerJoinPayload(1, 1, 57001).pack(),
                    ),
                    # bad WORKER_JOIN payload length
                    RJDAPPacket(
                        msg_type=MessageType.WORKER_JOIN,
                        flags=Flag.SYN,
                        worker_id=1,
                        task_id=0,
                        attempt_num=0,
                        fence_token=0,
                        payload=b"\x01\x02",
                    ),
                    # unexpected message type on server
                    RJDAPPacket(
                        msg_type=MessageType.TASK_DISPATCH,
                        flags=Flag.NONE,
                        worker_id=1,
                        task_id=1,
                        attempt_num=1,
                        fence_token=1,
                        payload=b"x" * 16,
                    ),
                    # TASK_RESULT from unregistered worker
                    RJDAPPacket(
                        msg_type=MessageType.TASK_RESULT,
                        flags=Flag.NONE,
                        worker_id=99,
                        task_id=1,
                        attempt_num=1,
                        fence_token=1,
                        payload=TaskResultPayload(0, 0, 0, 1).pack(),
                    ),
                ]
                for pkt in bad_pkts:
                    hub.handle_datagram(pkt.to_bytes(), addr)

                # Heartbeat from unregistered worker should not log VALID
                hb_unknown = RJDAPPacket(
                    msg_type=MessageType.HEARTBEAT,
                    flags=Flag.NONE,
                    worker_id=99,
                    task_id=0,
                    attempt_num=0,
                    fence_token=0,
                    payload=HeartbeatPayload(timestamp_ms=10).pack(),
                )
                hub.handle_datagram(hb_unknown.to_bytes(), addr)

                # Register worker 1 cleanly and send malformed TASK_RESULT payload + unknown task_id
                hub.handle_datagram(self._join_pkt(1, 57001), addr)
                hub.handle_datagram(
                    RJDAPPacket(
                        msg_type=MessageType.TASK_RESULT,
                        flags=Flag.NONE,
                        worker_id=1,
                        task_id=1,
                        attempt_num=1,
                        fence_token=1,
                        payload=b"\x00\x01",
                    ).to_bytes(),
                    addr,
                )
                hub.handle_datagram(
                    RJDAPPacket(
                        msg_type=MessageType.TASK_RESULT,
                        flags=Flag.NONE,
                        worker_id=1,
                        task_id=999,
                        attempt_num=1,
                        fence_token=1,
                        payload=TaskResultPayload(0, 0, 0, 1).pack(),
                    ).to_bytes(),
                    addr,
                )

                hub.logger.close()
                rx_lines = [
                    line
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                    if "| dir=RX |" in line
                ]
                valid_lines = [line for line in rx_lines if "| status=VALID" in line]
                drop_lines = [
                    line
                    for line in rx_lines
                    if "| status=DROP_MALFORMED" in line or "| status=UNEXPECTED_TYPE" in line
                ]
                unknown_lines = [line for line in rx_lines if "| status=UNKNOWN_WORKER" in line]

                # Only the single valid WORKER_JOIN should be logged as VALID
                self.assertEqual(len(valid_lines), 1)
                self.assertEqual(len(unknown_lines), 1)
                self.assertEqual(hub.malformed_packets_dropped, 6)
                self.assertEqual(len(drop_lines), hub.malformed_packets_dropped)
                self.assertEqual(len(rx_lines), 8)
            finally:
                hub.close()

    def test_worker_rx_log_matches_malformed_counter_on_payload_and_type_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "worker.log"
            worker = WorkerNodeClient(
                worker_id=1,
                server_host="127.0.0.1",
                server_port=9999,
                log_path=log_path,
            )
            addr = ("127.0.0.1", 9999)
            try:
                bad_pkts = [
                    # bad TASK_DISPATCH length (17 bytes)
                    RJDAPPacket(
                        msg_type=MessageType.TASK_DISPATCH,
                        flags=Flag.NONE,
                        worker_id=1,
                        task_id=1,
                        attempt_num=1,
                        fence_token=1,
                        payload=b"x" * 17,
                    ),
                    # bad ACK_RESULT payload length
                    RJDAPPacket(
                        msg_type=MessageType.ACK_RESULT,
                        flags=Flag.ACK,
                        worker_id=1,
                        task_id=1,
                        attempt_num=1,
                        fence_token=1,
                        payload=b"\x00\x01",
                    ),
                    # unexpected type on worker
                    RJDAPPacket(
                        msg_type=MessageType.TASK_RESULT,
                        flags=Flag.NONE,
                        worker_id=1,
                        task_id=1,
                        attempt_num=1,
                        fence_token=1,
                        payload=TaskResultPayload(0, 0, 0, 1).pack(),
                    ),
                    # WORKER_JOIN missing Flag.ACK
                    RJDAPPacket(
                        msg_type=MessageType.WORKER_JOIN,
                        flags=Flag.SYN,
                        worker_id=1,
                        task_id=0,
                        attempt_num=0,
                        fence_token=0,
                        payload=WorkerJoinPayload(1, 1, 9999).pack(),
                    ),
                ]
                for pkt in bad_pkts:
                    worker.handle_datagram(pkt.to_bytes(), addr)

                worker.logger.close()
                rx_lines = [
                    line
                    for line in log_path.read_text(encoding="utf-8").splitlines()
                    if "| dir=RX |" in line
                ]
                valid_lines = [line for line in rx_lines if "| status=VALID" in line]
                drop_lines = [
                    line
                    for line in rx_lines
                    if "| status=DROP_MALFORMED" in line or "| status=UNEXPECTED_TYPE" in line
                ]

                self.assertEqual(valid_lines, [])
                self.assertEqual(worker.malformed_packets_dropped, 4)
                self.assertEqual(len(drop_lines), worker.malformed_packets_dropped)
                self.assertEqual(len(rx_lines), 4)
            finally:
                worker.close()

    def test_ack_result_validates_status_code_and_fence_token(self) -> None:
        worker = WorkerNodeClient(worker_id=1, server_host="127.0.0.1", server_port=9999)
        addr = ("127.0.0.1", 9999)
        try:
            worker.unacked_results[5] = PendingResultEntry(
                task_id=5,
                attempt_num=2,
                fence_token=2,
                result=TaskResultPayload(1, 2, 3, 4),
                last_sent_at=time.monotonic(),
            )
            steps = [
                (Flag.ACK | Flag.COMMITTED, 9, 2, 2, 1, 0, True),   # invalid status_code
                (Flag.ACK | Flag.COMMITTED, 0, 1, 1, 1, 1, True),   # older fence_token
                (Flag.ACK | Flag.COMMITTED, 0, 2, 2, 1, 2, False),  # matching fence commits
            ]
            for flags, status, attempt, fence, exp_malformed, exp_acks, still_pending in steps:
                ack = RJDAPPacket(
                    msg_type=MessageType.ACK_RESULT,
                    flags=flags,
                    worker_id=1,
                    task_id=5,
                    attempt_num=attempt,
                    fence_token=fence,
                    payload=AckResultPayload(status_code=status, committed_worker_id=1).pack(),
                )
                worker.handle_datagram(ack.to_bytes(), addr)
                self.assertEqual(worker.malformed_packets_dropped, exp_malformed)
                self.assertEqual(worker.acks_received, exp_acks)
                self.assertEqual(5 in worker.unacked_results, still_pending)
        finally:
            worker.close()

    def test_live_heartbeat_payload_tracks_active_and_idle_state(self) -> None:
        worker = WorkerNodeClient(worker_id=1, server_host="127.0.0.1", server_port=9999)
        real_sock = worker.sock
        fake_sock = _ScriptedSocket()
        worker.sock = fake_sock
        addr = ("127.0.0.1", 9999)
        try:
            worker.send_heartbeat()
            idle_pkt = RJDAPPacket.from_bytes(fake_sock.sent[-1][0])
            idle_hb = HeartbeatPayload.unpack(idle_pkt.payload)
            self.assertEqual((idle_pkt.task_id, idle_hb.active_task_id, idle_hb.load_pct), (0, 0, 0))

            disp = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.NONE,
                worker_id=1,
                task_id=42,
                attempt_num=2,
                fence_token=3,
                payload=TaskDispatchPayload(0, 8, 0, 1).pack(),
            )
            worker.handle_datagram(disp.to_bytes(), addr)
            worker.send_heartbeat()
            busy_pkt = RJDAPPacket.from_bytes(fake_sock.sent[-1][0])
            busy_hb = HeartbeatPayload.unpack(busy_pkt.payload)
            self.assertEqual(
                (busy_pkt.task_id, busy_pkt.attempt_num, busy_pkt.fence_token, busy_hb.active_task_id, busy_hb.load_pct),
                (42, 2, 3, 42, 100),
            )

            ack = RJDAPPacket(
                msg_type=MessageType.ACK_RESULT,
                flags=Flag.ACK | Flag.COMMITTED,
                worker_id=1,
                task_id=42,
                attempt_num=2,
                fence_token=3,
                payload=AckResultPayload(status_code=0, committed_worker_id=1).pack(),
            )
            worker.handle_datagram(ack.to_bytes(), addr)
            worker.send_heartbeat()
            done_hb = HeartbeatPayload.unpack(RJDAPPacket.from_bytes(fake_sock.sent[-1][0]).payload)
            self.assertEqual((done_hb.active_task_id, done_hb.load_pct), (0, 0))
        finally:
            worker.sock = real_sock
            worker.close()
            real_sock.close()

    def test_out_of_order_delayed_task_dispatch_preserves_newer_fence_token(self) -> None:
        worker = WorkerNodeClient(worker_id=1, server_host="127.0.0.1", server_port=9999)
        real_sock = worker.sock
        fake_sock = _ScriptedSocket()
        worker.sock = fake_sock
        addr = ("127.0.0.1", 9999)
        payload = TaskDispatchPayload(0, 8, 0, 1).pack()
        try:
            newer = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.RETRANSMIT,
                worker_id=1,
                task_id=7,
                attempt_num=2,
                fence_token=2,
                payload=payload,
            )
            older = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.NONE,
                worker_id=1,
                task_id=7,
                attempt_num=1,
                fence_token=1,
                payload=payload,
            )
            worker.handle_datagram(newer.to_bytes(), addr)
            sent_after_newer = len(fake_sock.sent)
            self.assertEqual(worker.unacked_results[7].fence_token, 2)

            worker.handle_datagram(older.to_bytes(), addr)
            self.assertEqual(worker.unacked_results[7].fence_token, 2)
            self.assertEqual(worker.unacked_results[7].attempt_num, 2)
            self.assertEqual(len(fake_sock.sent), sent_after_newer)

            ack = RJDAPPacket(
                msg_type=MessageType.ACK_RESULT,
                flags=Flag.ACK | Flag.COMMITTED,
                worker_id=1,
                task_id=7,
                attempt_num=2,
                fence_token=2,
                payload=AckResultPayload(status_code=0, committed_worker_id=1).pack(),
            )
            worker.handle_datagram(ack.to_bytes(), addr)
            self.assertNotIn(7, worker.unacked_results)

            worker.handle_datagram(older.to_bytes(), addr)
            self.assertNotIn(7, worker.unacked_results)
            self.assertEqual(len(fake_sock.sent), sent_after_newer)
        finally:
            worker.sock = real_sock
            worker.close()
            real_sock.close()

    def test_timed_out_task_requeued_at_front_of_pending_queue(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=20,
            min_workers=2,
            timeout_ms=50,
            worker_dead_ms=5000,
            shutdown_linger_ms=0,
        )
        try:
            addr1 = ("127.0.0.1", 58001)
            addr2 = ("127.0.0.1", 58002)
            hub.handle_datagram(self._join_pkt(1, addr1[1]), addr1)
            hub.handle_datagram(self._join_pkt(2, addr2[1]), addr2)

            self.assertEqual(hub.workers[1].active_task_id, 1)
            self.assertEqual(hub.workers[2].active_task_id, 2)
            self.assertEqual(list(hub.pending_queue), list(range(3, 21)))

            now = time.perf_counter()
            hub.tasks[1].dispatched_at = now - 0.10
            hub.tasks[2].dispatched_at = now
            hub.workers[1].last_seen = now
            hub.workers[2].last_seen = now

            hub._check_timeouts(now=now)

            # Worker 1 skips its own timed-out task 1 and picks up task 3;
            # task 1 stays at the very front of pending_queue ahead of 4..20.
            self.assertEqual(hub.workers[1].active_task_id, 3)
            self.assertEqual(hub.pending_queue[0], 1)
            self.assertEqual(list(hub.pending_queue), [1] + list(range(4, 21)))

            # As soon as worker 2 finishes task 2, it immediately receives timed-out task 1.
            t2 = hub.tasks[2]
            res2 = execute_task_computation(2, t2.dispatch_payload)
            hub.handle_datagram(
                RJDAPPacket(
                    msg_type=MessageType.TASK_RESULT,
                    flags=Flag.NONE,
                    worker_id=2,
                    task_id=2,
                    attempt_num=t2.attempt_num,
                    fence_token=t2.fence_token,
                    payload=res2.pack(),
                ).to_bytes(),
                addr2,
            )

            self.assertEqual(hub.workers[2].active_task_id, 1)
            self.assertEqual(hub.tasks[1].attempt_num, 2)
            self.assertEqual(hub.tasks[1].fence_token, 2)
            self.assertEqual(hub.pending_queue[0], 4)
        finally:
            hub.close()

    def test_dead_worker_eviction_requeues_tasks_at_front_in_oldest_first_order(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=20,
            min_workers=3,
            timeout_ms=500,
            worker_dead_ms=100,
            shutdown_linger_ms=0,
        )
        try:
            addrs = {wid: ("127.0.0.1", 58100 + wid) for wid in (1, 2, 3)}
            for wid, addr in addrs.items():
                hub.handle_datagram(self._join_pkt(wid, addr[1]), addr)

            self.assertEqual(hub.workers[1].active_task_id, 1)
            self.assertEqual(hub.workers[2].active_task_id, 2)
            self.assertEqual(hub.workers[3].active_task_id, 3)

            now = time.perf_counter()
            # Make task 2 older than task 1 to verify oldest-first priority ordering.
            hub.tasks[2].first_dispatched_at = now - 5.0
            hub.tasks[1].first_dispatched_at = now - 2.0
            hub.workers[1].last_seen = now - 0.25
            hub.workers[2].last_seen = now - 0.25
            hub.workers[3].last_seen = now

            reclaimed = hub._evict_dead_workers(now=now)
            self.assertEqual(reclaimed, 2)
            self.assertEqual(hub.workers[1].state, WorkerState.DEAD)
            self.assertEqual(hub.workers[2].state, WorkerState.DEAD)
            self.assertEqual(list(hub.pending_queue)[:4], [2, 1, 4, 5])

            # When healthy worker 3 completes task 3, it immediately receives oldest reclaimed task 2.
            t3 = hub.tasks[3]
            res3 = execute_task_computation(3, t3.dispatch_payload)
            hub.handle_datagram(
                RJDAPPacket(
                    msg_type=MessageType.TASK_RESULT,
                    flags=Flag.NONE,
                    worker_id=3,
                    task_id=3,
                    attempt_num=t3.attempt_num,
                    fence_token=t3.fence_token,
                    payload=res3.pack(),
                ).to_bytes(),
                addrs[3],
            )
            self.assertEqual(hub.workers[3].active_task_id, 2)
            self.assertEqual(hub.pending_queue[0], 1)
        finally:
            hub.close()

    def test_multiple_timed_out_tasks_preserve_oldest_first_order_at_front(self) -> None:
        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=10,
            min_workers=2,
            timeout_ms=50,
            worker_dead_ms=5000,
            shutdown_linger_ms=0,
        )
        try:
            addr1 = ("127.0.0.1", 58201)
            addr2 = ("127.0.0.1", 58202)
            hub.handle_datagram(self._join_pkt(1, addr1[1]), addr1)
            hub.handle_datagram(self._join_pkt(2, addr2[1]), addr2)

            now = time.perf_counter()
            hub.tasks[1].first_dispatched_at = now - 1.0
            hub.tasks[2].first_dispatched_at = now - 3.0
            hub.tasks[1].dispatched_at = now - 0.10
            hub.tasks[2].dispatched_at = now - 0.10
            hub.workers[1].last_seen = now
            hub.workers[2].last_seen = now

            # Pause scheduling by marking both workers dead only after verifying timeout ordering
            # via direct _requeue_front behavior in _check_timeouts when both workers time out.
            hub._check_timeouts(now=now)

            # Both workers are alive and idle after timeout, so worker 1 gets task 2 (oldest,
            # not timed out by worker 1) and worker 2 gets task 1 (not timed out by worker 2).
            self.assertEqual(hub.workers[1].active_task_id, 2)
            self.assertEqual(hub.workers[2].active_task_id, 1)
            self.assertEqual(list(hub.pending_queue), list(range(3, 11)))
        finally:
            hub.close()


if __name__ == "__main__":
    unittest.main()
