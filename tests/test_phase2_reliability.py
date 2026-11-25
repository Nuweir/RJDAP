"""Regression tests for Phase 2 server scheduling, crash recovery, bounded retries, and symmetric fragmentation."""

import socket
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rjdap.protocol import (
    AckResultPayload,
    Flag,
    HeartbeatPayload,
    MessageType,
    RJDAPPacket,
    TaskResultPayload,
    WorkerJoinPayload,
    execute_task_computation,
    fragment_payload,
)
from rjdap.server import CommandHubServer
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


if __name__ == "__main__":
    unittest.main()
