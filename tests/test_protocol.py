"""Unit tests for the RJDAP-LF v1 binary protocol and deterministic task execution."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rjdap.protocol import (
    HEADER_FORMAT,
    HEADER_SIZE,
    MAX_DATAGRAM_SIZE,
    MAX_PAYLOAD_SIZE,
    PROTOCOL_MAGIC,
    PROTOCOL_VERSION,
    AckResultPayload,
    Flag,
    HeartbeatPayload,
    MessageType,
    ProtocolError,
    RJDAPPacket,
    TaskDispatchPayload,
    TaskResultPayload,
    WorkerJoinPayload,
    compute_crc32,
    execute_task_computation,
)


class TestRJDAPProtocol(unittest.TestCase):
    def test_header_constants_and_size(self) -> None:
        self.assertEqual(HEADER_SIZE, 20)
        self.assertEqual(struct.calcsize(HEADER_FORMAT), 20)
        self.assertEqual(MAX_PAYLOAD_SIZE, 512)
        self.assertEqual(MAX_DATAGRAM_SIZE, 532)
        self.assertEqual(PROTOCOL_MAGIC, 0x524A)
        self.assertEqual(PROTOCOL_VERSION, 1)

    def test_worker_join_roundtrip(self) -> None:
        join_payload = WorkerJoinPayload(capabilities=1, max_concurrency=1, listen_port=54321)
        payload_bytes = join_payload.pack()
        self.assertEqual(len(payload_bytes), 4)

        pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN,
            worker_id=1,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=payload_bytes,
        )
        raw = pkt.to_bytes()
        self.assertEqual(len(raw), 24)

        parsed = RJDAPPacket.from_bytes(raw)
        self.assertEqual(parsed.version, PROTOCOL_VERSION)
        self.assertEqual(parsed.msg_type, MessageType.WORKER_JOIN)
        self.assertEqual(parsed.flags, Flag.SYN)
        self.assertEqual(parsed.worker_id, 1)
        self.assertEqual(parsed.task_id, 0)
        self.assertEqual(parsed.attempt_num, 0)
        self.assertEqual(parsed.fence_token, 0)
        self.assertEqual(parsed.payload_length, 4)
        self.assertEqual(parsed.payload_checksum, compute_crc32(payload_bytes))

        unpacked_join = WorkerJoinPayload.unpack(parsed.payload)
        self.assertEqual(unpacked_join.capabilities, 1)
        self.assertEqual(unpacked_join.max_concurrency, 1)
        self.assertEqual(unpacked_join.listen_port, 54321)

    def test_task_dispatch_roundtrip(self) -> None:
        task_payload = TaskDispatchPayload(
            range_start=0,
            range_end=250,
            target_prefix=0x00,
            seed=1042,
        )
        payload_bytes = task_payload.pack()
        self.assertEqual(len(payload_bytes), 16)

        pkt = RJDAPPacket(
            msg_type=MessageType.TASK_DISPATCH,
            flags=Flag.NONE,
            worker_id=2,
            task_id=42,
            attempt_num=1,
            fence_token=1,
            payload=payload_bytes,
        )
        raw = pkt.to_bytes()
        self.assertEqual(len(raw), 36)

        parsed = RJDAPPacket.from_bytes(raw)
        self.assertEqual(parsed.msg_type, MessageType.TASK_DISPATCH)
        self.assertEqual(parsed.worker_id, 2)
        self.assertEqual(parsed.task_id, 42)
        self.assertEqual(parsed.attempt_num, 1)
        self.assertEqual(parsed.fence_token, 1)

        unpacked_task = TaskDispatchPayload.unpack(parsed.payload)
        self.assertEqual(unpacked_task.range_start, 0)
        self.assertEqual(unpacked_task.range_end, 250)
        self.assertEqual(unpacked_task.target_prefix, 0x00)
        self.assertEqual(unpacked_task.seed, 1042)

    def test_task_result_and_ack_roundtrip(self) -> None:
        res_payload = TaskResultPayload(
            matched_count=3,
            best_nonce=17,
            digest_head=0x00A1B2C3,
            compute_time_us=420,
        )
        raw_res = RJDAPPacket(
            msg_type=MessageType.TASK_RESULT,
            flags=Flag.COMMITTED,
            worker_id=3,
            task_id=99,
            attempt_num=1,
            fence_token=1,
            payload=res_payload.pack(),
        ).to_bytes()
        self.assertEqual(len(raw_res), 36)

        parsed_res = RJDAPPacket.from_bytes(raw_res)
        unpacked_res = TaskResultPayload.unpack(parsed_res.payload)
        self.assertEqual(unpacked_res.matched_count, 3)
        self.assertEqual(unpacked_res.best_nonce, 17)
        self.assertEqual(unpacked_res.digest_head, 0x00A1B2C3)
        self.assertEqual(unpacked_res.compute_time_us, 420)

        ack_payload = AckResultPayload(status_code=0, committed_worker_id=3)
        raw_ack = RJDAPPacket(
            msg_type=MessageType.ACK_RESULT,
            flags=Flag.COMMITTED,
            worker_id=3,
            task_id=99,
            attempt_num=1,
            fence_token=1,
            payload=ack_payload.pack(),
        ).to_bytes()
        self.assertEqual(len(raw_ack), 24)
        parsed_ack = RJDAPPacket.from_bytes(raw_ack)
        unpacked_ack = AckResultPayload.unpack(parsed_ack.payload)
        self.assertEqual(unpacked_ack.status_code, 0)
        self.assertEqual(unpacked_ack.committed_worker_id, 3)

    def test_heartbeat_roundtrip(self) -> None:
        hb = HeartbeatPayload(timestamp_ms=12345678, active_task_id=7, load_pct=50)
        raw = RJDAPPacket(
            msg_type=MessageType.HEARTBEAT,
            flags=Flag.NONE,
            worker_id=4,
            task_id=7,
            attempt_num=1,
            fence_token=1,
            payload=hb.pack(),
        ).to_bytes()
        self.assertEqual(len(raw), 32)
        parsed = RJDAPPacket.from_bytes(raw)
        unpacked = HeartbeatPayload.unpack(parsed.payload)
        self.assertEqual(unpacked.timestamp_ms, 12345678)
        self.assertEqual(unpacked.active_task_id, 7)
        self.assertEqual(unpacked.load_pct, 50)

    def test_rejects_short_packet(self) -> None:
        with self.assertRaises(ProtocolError):
            RJDAPPacket.from_bytes(b"\x52\x4a\x11")

    def test_rejects_invalid_magic(self) -> None:
        pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN,
            worker_id=1,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=b"\x01\x01\x13\x88",
        )
        raw = bytearray(pkt.to_bytes())
        raw[0] = 0x00
        with self.assertRaises(ProtocolError):
            RJDAPPacket.from_bytes(bytes(raw))

    def test_rejects_unsupported_version(self) -> None:
        pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN,
            worker_id=1,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=b"\x01\x01\x13\x88",
        )
        raw = bytearray(pkt.to_bytes())
        raw[2] = (2 << 4) | int(MessageType.WORKER_JOIN)
        with self.assertRaises(ProtocolError):
            RJDAPPacket.from_bytes(bytes(raw))

    def test_rejects_invalid_message_type(self) -> None:
        pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN,
            worker_id=1,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=b"\x01\x01\x13\x88",
        )
        raw = bytearray(pkt.to_bytes())
        raw[2] = (PROTOCOL_VERSION << 4) | 0x0F
        with self.assertRaises(ProtocolError):
            RJDAPPacket.from_bytes(bytes(raw))

    def test_rejects_payload_length_mismatch(self) -> None:
        pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN,
            worker_id=1,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=b"\x01\x01\x13\x88",
        )
        raw = pkt.to_bytes() + b"\x99"
        with self.assertRaises(ProtocolError):
            RJDAPPacket.from_bytes(raw)

    def test_rejects_oversized_payload(self) -> None:
        with self.assertRaises(ProtocolError):
            RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.NONE,
                worker_id=1,
                task_id=1,
                attempt_num=1,
                fence_token=1,
                payload=b"x" * (MAX_PAYLOAD_SIZE + 1),
            ).to_bytes()

    def test_rejects_checksum_mismatch(self) -> None:
        pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN,
            worker_id=1,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=b"\x01\x01\x13\x88",
        )
        raw = bytearray(pkt.to_bytes())
        raw[-1] ^= 0xFF
        with self.assertRaises(ProtocolError):
            RJDAPPacket.from_bytes(bytes(raw))

    def test_deterministic_task_computation(self) -> None:
        dispatch = TaskDispatchPayload(
            range_start=0,
            range_end=64,
            target_prefix=0x00,
            seed=1001,
        )
        res1 = execute_task_computation(task_id=1, dispatch=dispatch)
        res2 = execute_task_computation(task_id=1, dispatch=dispatch)
        self.assertEqual(res1.matched_count, res2.matched_count)
        self.assertEqual(res1.best_nonce, res2.best_nonce)
        self.assertEqual(res1.digest_head, res2.digest_head)


class TestRJDAPEndToEndAndSemantics(unittest.TestCase):
    def test_duplicate_result_suppression_and_stale_fence(self) -> None:
        from rjdap.server import CommandHubServer

        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=2,
            min_workers=1,
            timeout_ms=200,
            seed=100,
        )
        try:
            # Register worker 1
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
            self.assertIn(1, hub.workers)

            # Task 1 should have been dispatched to worker 1 with attempt=1, fence=1
            task1 = hub.tasks[1]
            self.assertEqual(task1.assigned_worker, 1)
            self.assertEqual(task1.attempt_num, 1)
            self.assertEqual(task1.fence_token, 1)

            res_payload = execute_task_computation(1, task1.dispatch_payload)
            res_pkt = RJDAPPacket(
                msg_type=MessageType.TASK_RESULT,
                flags=Flag.NONE,
                worker_id=1,
                task_id=1,
                attempt_num=1,
                fence_token=1,
                payload=res_payload.pack(),
            )
            hub.handle_datagram(res_pkt.to_bytes(), ("127.0.0.1", 50001))
            self.assertEqual(len(hub.committed_ledger), 1)
            self.assertEqual(hub.duplicate_results_dropped, 0)

            # Retransmit exact same result -> must not duplicate logical result
            rem_Duplicate = RJDAPPacket(
                msg_type=MessageType.TASK_RESULT,
                flags=Flag.RETRANSMIT,
                worker_id=1,
                task_id=1,
                attempt_num=1,
                fence_token=1,
                payload=res_payload.pack(),
            )
            hub.handle_datagram(rem_Duplicate.to_bytes(), ("127.0.0.1", 50001))
            self.assertEqual(len(hub.committed_ledger), 1)
            self.assertEqual(hub.duplicate_results_dropped, 1)

            # Simulate stale fence token on task 2
            task2 = hub.tasks[2]
            task2.fence_token = 2
            task2.attempt_num = 2
            stale_pkt = RJDAPPacket(
                msg_type=MessageType.TASK_RESULT,
                flags=Flag.NONE,
                worker_id=1,
                task_id=2,
                attempt_num=1,
                fence_token=1,
                payload=execute_task_computation(2, task2.dispatch_payload).pack(),
            )
            hub.handle_datagram(stale_pkt.to_bytes(), ("127.0.0.1", 50001))
            self.assertNotIn(2, hub.committed_ledger)
            self.assertEqual(hub.stale_results_fenced, 1)
        finally:
            hub.close()


if __name__ == "__main__":
    unittest.main()
