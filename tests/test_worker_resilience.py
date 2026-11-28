"""Unit tests for P2-03 worker socket-level error resilience."""

import errno
import json
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rjdap.protocol import (
    Flag,
    HeartbeatPayload,
    MessageType,
    RJDAPPacket,
    TaskDispatchPayload,
    TaskResultPayload,
    WorkerJoinPayload,
)
from rjdap.worker import PendingResultEntry, WorkerNodeClient
from rjdap.worker import main as worker_main


class FakeSocket:
    """Scripted UDP socket stand-in for deterministic socket-error tests."""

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

    def bind(self, addr):
        self._addr = addr

    def settimeout(self, timeout):
        pass

    def getsockname(self):
        return getattr(self, "_addr", ("127.0.0.1", 50001))

    def close(self):
        pass


def _heartbeat_packet(worker_id: int) -> RJDAPPacket:
    return RJDAPPacket(
        msg_type=MessageType.HEARTBEAT,
        flags=Flag.NONE,
        worker_id=worker_id,
        task_id=0,
        attempt_num=0,
        fence_token=0,
        payload=HeartbeatPayload(timestamp_ms=0, active_task_id=0, load_pct=0).pack(),
    )


def _shutdown_datagram(worker_id: int) -> bytes:
    return RJDAPPacket(
        msg_type=MessageType.HEARTBEAT,
        flags=Flag.SHUTDOWN,
        worker_id=worker_id,
        task_id=0,
        attempt_num=0,
        fence_token=0,
        payload=HeartbeatPayload(timestamp_ms=0, active_task_id=0, load_pct=0).pack(),
    ).to_bytes()


class TestWorkerResilience(unittest.TestCase):
    def _make_worker(self, log_path=None, summary_path=None):
        worker = WorkerNodeClient(
            worker_id=1,
            server_host="127.0.0.1",
            server_port=9999,
            log_path=log_path,
            summary_path=summary_path,
        )
        return worker, worker.sock

    def _close(self, worker: WorkerNodeClient, real_sock: socket.socket) -> None:
        worker.close()
        real_sock.close()

    def test_send_packet_swallows_connection_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "worker.log"
            worker, real_sock = self._make_worker(log_path=log_path)
            worker.sock = FakeSocket(send_effects=[ConnectionResetError(10054, "reset")])
            try:
                ok = worker._send_packet(_heartbeat_packet(1), note="WORKER_HEARTBEAT")
                self.assertFalse(ok)
                self.assertEqual(worker.socket_send_errors, 1)
                self.assertEqual(worker.socket_errors_handled, 1)

                worker.logger.close()
                text = log_path.read_text(encoding="utf-8")
                self.assertIn("status=SEND_ERROR", text)
                self.assertIn(
                    "WORKER_HEARTBEAT_SEND_ERROR_ConnectionResetError_10054", text
                )
                note_value = text.split("note=", 1)[1].strip()
                for bad in ("|", "=", "(", ")"):
                    self.assertNotIn(bad, note_value)
            finally:
                self._close(worker, real_sock)

    def test_send_packet_handles_generic_oserror(self) -> None:
        worker, real_sock = self._make_worker()
        worker.sock = FakeSocket(
            send_effects=[OSError(errno.ENETUNREACH, "unreachable")]
        )
        try:
            ok = worker._send_packet(_heartbeat_packet(1))
            self.assertFalse(ok)
            self.assertEqual(worker.socket_errors_handled, 1)
            self.assertEqual(worker.socket_send_errors, 1)
            self.assertTrue(worker.last_socket_error.startswith("send_OSError_"))
        finally:
            self._close(worker, real_sock)

    def test_send_worker_join_failure_does_not_crash(self) -> None:
        worker, real_sock = self._make_worker()
        worker.sock = FakeSocket(send_effects=[ConnectionResetError(10054, "reset")])
        try:
            worker.send_worker_join(is_retry=False)
            self.assertGreater(worker.last_join_sent, 0.0)
            self.assertEqual(worker.socket_send_errors, 1)
        finally:
            self._close(worker, real_sock)

    def test_run_survives_recv_reset_and_writes_summary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            summary_path = Path(td) / "summary.json"
            log_path = Path(td) / "worker.log"
            worker, real_sock = self._make_worker(
                log_path=log_path, summary_path=summary_path
            )
            worker.sock = FakeSocket(
                recv_effects=[
                    ConnectionResetError(10054, "reset"),
                    (_shutdown_datagram(1), ("127.0.0.1", 9999)),
                ]
            )
            try:
                summary = worker.run(max_runtime_sec=1.0)
                self.assertTrue(worker.should_stop)
                self.assertEqual(summary["socket_recv_errors"], 1)
                self.assertEqual(summary["socket_errors_handled"], 1)
                self.assertTrue(summary_path.exists())

                written = json.loads(summary_path.read_text(encoding="utf-8"))
                self.assertEqual(written["socket_recv_errors"], 1)

                log_text = log_path.read_text(encoding="utf-8")
                self.assertNotIn("RECV_ERROR", log_text)
                self.assertNotIn("type=MALFORMED", log_text)
                self.assertIn("status=VALID", log_text)
            finally:
                self._close(worker, real_sock)

    def test_run_survives_repeated_recv_errors(self) -> None:
        worker, real_sock = self._make_worker()
        worker.sock = FakeSocket(
            recv_effects=[ConnectionResetError(10054, "reset")] * 5
            + [(_shutdown_datagram(1), ("127.0.0.1", 9999))]
        )
        try:
            summary = worker.run(max_runtime_sec=1.0)
            self.assertTrue(worker.should_stop)
            self.assertEqual(summary["socket_recv_errors"], 5)
        finally:
            self._close(worker, real_sock)

    def test_summary_includes_socket_error_fields(self) -> None:
        worker, real_sock = self._make_worker()
        worker.sock = FakeSocket(send_effects=[ConnectionResetError(10054, "reset")])
        try:
            worker._send_packet(_heartbeat_packet(1))
            worker._note_socket_error("recv", ConnectionResetError(10054, "reset"))
            worker.started_at_ns = time.perf_counter_ns()

            summary = worker.get_summary()
            self.assertEqual(summary["socket_errors_handled"], 2)
            self.assertEqual(summary["socket_send_errors"], 1)
            self.assertEqual(summary["socket_recv_errors"], 1)
            self.assertEqual(summary["last_socket_error"], "recv_ConnectionResetError_10054")
        finally:
            self._close(worker, real_sock)

    def test_failed_result_send_does_not_update_last_active(self) -> None:
        worker, real_sock = self._make_worker()
        worker.sock = FakeSocket(send_effects=[ConnectionResetError(10054, "reset")])
        try:
            worker.last_active_ns = 12345
            dispatch = TaskDispatchPayload(
                range_start=0, range_end=8, target_prefix=0, seed=1
            )
            pkt = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.NONE,
                worker_id=1,
                task_id=1,
                attempt_num=1,
                fence_token=1,
                payload=dispatch.pack(),
            )
            worker._handle_task_dispatch(pkt)

            self.assertEqual(worker.last_active_ns, 12345)
            self.assertEqual(worker.socket_send_errors, 1)
            self.assertEqual(worker.tasks_executed, 1)
            self.assertIn(1, worker.unacked_results)
        finally:
            self._close(worker, real_sock)

    def test_failed_retransmit_does_not_increment_retransmission_count(self) -> None:
        worker, real_sock = self._make_worker()
        worker.sock = FakeSocket(send_effects=[ConnectionResetError(10054, "reset")])
        try:
            worker.registered = True
            worker.last_heartbeat_sent = time.monotonic()
            entry = PendingResultEntry(
                task_id=7,
                attempt_num=1,
                fence_token=1,
                result=TaskResultPayload(
                    matched_count=0,
                    best_nonce=0,
                    digest_head=0,
                    compute_time_us=0,
                ),
                last_sent_at=time.monotonic() - 10.0,
            )
            worker.unacked_results[7] = entry

            worker._check_timers()

            self.assertEqual(worker.result_retransmissions, 0)
            self.assertEqual(entry.retransmissions, 0)
            self.assertEqual(worker.socket_send_errors, 1)
        finally:
            self._close(worker, real_sock)

    def test_worker_cli_exit_code_for_zero_tasks_when_registered(self) -> None:
        addr = ("127.0.0.1", 9999)
        join_ack = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN | Flag.ACK,
            worker_id=1,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=WorkerJoinPayload(1, 1, 50001).pack(),
        ).to_bytes()
        shutdown = _shutdown_datagram(1)
        cases = (
            ([(join_ack, addr), (shutdown, addr)], 0),
            ([(shutdown, addr)], 1),
        )
        for recv_effects, expected_rc in cases:
            with self.subTest(expected_rc=expected_rc), tempfile.TemporaryDirectory() as td:
                fake_sock = FakeSocket(recv_effects=recv_effects)
                with mock.patch("rjdap.worker.socket.socket", return_value=fake_sock):
                    rc = worker_main(
                        [
                            "--worker-id",
                            "1",
                            "--max-runtime",
                            "0.5",
                            "--log-file",
                            str(Path(td) / "w.log"),
                        ]
                    )
                self.assertEqual(rc, expected_rc)


if __name__ == "__main__":
    unittest.main()
