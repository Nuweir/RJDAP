"""Unit tests for P2-04 FRAG_MORE fragmentation and reassembly."""

import struct
import sys
import unittest
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rjdap.protocol import (
    FRAG_BUFFER_TTL_SEC,
    FRAG_SUBHEADER_FORMAT,
    FRAG_SUBHEADER_SIZE,
    FRAGMENT_DATA_SIZE,
    HEADER_SIZE,
    MAX_DATAGRAM_SIZE,
    MAX_FRAGMENT_COUNT,
    MAX_FRAGMENTED_PAYLOAD_SIZE,
    MAX_PAYLOAD_SIZE,
    MAX_REASSEMBLY_BUFFERS,
    MAX_REASSEMBLY_TOMBSTONES,
    Flag,
    FragmentReassembler,
    FragmentStats,
    MessageType,
    ProtocolError,
    RJDAPPacket,
    TaskDispatchPayload,
    fragment_payload,
)
from rjdap.server import CommandHubServer
from rjdap.worker import WorkerNodeClient

START_NS = 1_000_000_000
TTL_NS = int(FRAG_BUFFER_TTL_SEC * 1_000_000_000)


def _parsed(packet: RJDAPPacket) -> RJDAPPacket:
    return RJDAPPacket.from_bytes(packet.to_bytes())


def _fragments(
    payload: bytes,
    *,
    task_id: int = 1,
    fence_token: int = 1,
    flags: Flag = Flag.NONE,
    msg_type: MessageType = MessageType.TASK_DISPATCH,
) -> list[RJDAPPacket]:
    return fragment_payload(
        msg_type=msg_type,
        payload=payload,
        flags=flags,
        worker_id=7,
        task_id=task_id,
        attempt_num=1,
        fence_token=fence_token,
    )


def _subheader_packet(
    index: int,
    total: int,
    *,
    flags: Flag = Flag.FRAG_MORE,
    task_id: int = 1,
    chunk: bytes = b"x",
) -> RJDAPPacket:
    return RJDAPPacket(
        msg_type=MessageType.TASK_DISPATCH,
        flags=flags,
        worker_id=7,
        task_id=task_id,
        attempt_num=1,
        fence_token=1,
        payload=struct.pack(FRAG_SUBHEADER_FORMAT, index, total) + chunk,
    )


class TestFragmentationProtocol(unittest.TestCase):
    def test_subheader_constants_and_wire_limits(self) -> None:
        self.assertEqual(FRAG_SUBHEADER_FORMAT, "!HH")
        self.assertEqual(FRAG_SUBHEADER_SIZE, 4)
        self.assertEqual(struct.calcsize(FRAG_SUBHEADER_FORMAT), 4)
        self.assertEqual(MAX_PAYLOAD_SIZE, 512)
        self.assertEqual(MAX_DATAGRAM_SIZE, 532)
        self.assertEqual(FRAGMENT_DATA_SIZE, 508)
        self.assertEqual(MAX_FRAGMENT_COUNT, 64)
        self.assertEqual(MAX_FRAGMENTED_PAYLOAD_SIZE, 32512)
        self.assertEqual(MAX_REASSEMBLY_BUFFERS, 16)
        self.assertEqual(MAX_REASSEMBLY_TOMBSTONES, 16)

    def test_small_payloads_not_fragmented(self) -> None:
        for size in (0, 1, FRAGMENT_DATA_SIZE):
            with self.subTest(size=size):
                payload = bytes((i % 251) for i in range(size))
                packets = _fragments(payload)
                self.assertEqual(len(packets), 1)
                self.assertFalse(packets[0].flags & Flag.FRAG_MORE)
                self.assertEqual(packets[0].payload, payload)
                self.assertLessEqual(len(packets[0].to_bytes()), MAX_DATAGRAM_SIZE)

    def test_fragment_boundaries(self) -> None:
        payload_509 = b"a" * (FRAGMENT_DATA_SIZE + 1)
        packets = _fragments(payload_509)
        self.assertEqual(len(packets), 2)
        self.assertEqual([p.flags for p in packets], [Flag.FRAG_MORE, Flag.FRAG_MORE])
        self.assertEqual(
            [struct.unpack(FRAG_SUBHEADER_FORMAT, p.payload[:4]) for p in packets],
            [(0, 2), (1, 2)],
        )
        self.assertEqual([len(p.payload) for p in packets], [512, 5])

        exact_multiple = b"b" * (FRAGMENT_DATA_SIZE * 2)
        packets = _fragments(exact_multiple)
        self.assertEqual(len(packets), 2)
        self.assertEqual([len(p.payload) for p in packets], [512, 512])
        self.assertEqual(b"".join(p.payload[4:] for p in packets), exact_multiple)

        maximum = b"c" * MAX_FRAGMENTED_PAYLOAD_SIZE
        packets = _fragments(maximum)
        self.assertEqual(len(packets), MAX_FRAGMENT_COUNT)
        self.assertTrue(all(len(p.payload) == MAX_PAYLOAD_SIZE for p in packets))
        self.assertEqual(b"".join(p.payload[4:] for p in packets), maximum)

    def test_send_cap_rejected(self) -> None:
        with self.assertRaises(ProtocolError):
            _fragments(b"x" * (MAX_FRAGMENTED_PAYLOAD_SIZE + 1))

    def test_fragment_builder_preserves_lease_fields_and_retransmit(self) -> None:
        payload = b"z" * 600
        packets = fragment_payload(
            msg_type=MessageType.TASK_DISPATCH,
            payload=payload,
            flags=Flag.RETRANSMIT,
            worker_id=7,
            task_id=42,
            attempt_num=3,
            fence_token=5,
        )
        self.assertEqual(len(packets), 2)
        for packet in packets:
            self.assertEqual(packet.msg_type, MessageType.TASK_DISPATCH)
            self.assertEqual(packet.flags, Flag.RETRANSMIT | Flag.FRAG_MORE)
            self.assertEqual(packet.worker_id, 7)
            self.assertEqual(packet.task_id, 42)
            self.assertEqual(packet.attempt_num, 3)
            self.assertEqual(packet.fence_token, 5)
            self.assertLessEqual(len(packet.to_bytes()), MAX_DATAGRAM_SIZE)
            parsed = _parsed(packet)
            self.assertEqual(parsed.flags, Flag.RETRANSMIT | Flag.FRAG_MORE)

    def test_reassemble_in_order_reversed_shuffled(self) -> None:
        payload = bytes((i % 256) for i in range(1200))
        fragments = [_parsed(packet) for packet in _fragments(payload)]
        orders = ([0, 1, 2], [2, 1, 0], [1, 2, 0])
        for order in orders:
            with self.subTest(order=order):
                reassembler = FragmentReassembler()
                result = None
                for index in order:
                    result = reassembler.add(fragments[index], now_ns=START_NS)
                self.assertIsNotNone(result)
                self.assertEqual(result.payload, payload)
                self.assertEqual(result.msg_type, MessageType.TASK_DISPATCH)
                self.assertEqual(result.task_id, 1)
                self.assertEqual(result.fence_token, 1)

    def test_equal_duplicate_dropped_once(self) -> None:
        payload = b"d" * 600
        fragments = [_parsed(p) for p in _fragments(payload)]
        stats = FragmentStats()
        reassembler = FragmentReassembler(stats=stats)
        self.assertIsNone(reassembler.add(fragments[0], now_ns=START_NS))
        self.assertIsNone(reassembler.add(fragments[0], now_ns=START_NS + 1))
        result = reassembler.add(fragments[1], now_ns=START_NS + 2)
        self.assertIsNotNone(result)
        self.assertEqual(result.payload, payload)
        self.assertEqual(stats.fragments_received, 2)
        self.assertEqual(stats.fragments_dropped, 1)
        self.assertEqual(stats.messages_reassembled, 1)

    def test_conflicting_duplicate_rejected(self) -> None:
        stats = FragmentStats()
        reassembler = FragmentReassembler(stats=stats)
        first = _parsed(_fragments(b"a" * 600)[0])
        conflicting = _parsed(_fragments(b"b" * 600)[0])
        self.assertIsNone(reassembler.add(first, now_ns=START_NS))
        with self.assertRaises(ProtocolError):
            reassembler.add(conflicting, now_ns=START_NS + 1)
        self.assertEqual(stats.fragments_received, 1)
        self.assertEqual(stats.fragments_dropped, 1)

    def test_duplicate_after_completion_tombstoned_and_expires(self) -> None:
        payload = b"t" * 600
        fragments = [_parsed(p) for p in _fragments(payload)]
        reassembler = FragmentReassembler()
        self.assertIsNone(reassembler.add(fragments[0], now_ns=START_NS))
        self.assertIsNotNone(reassembler.add(fragments[1], now_ns=START_NS))
        self.assertIsNone(reassembler.add(fragments[0], now_ns=START_NS + 1))
        self.assertEqual(reassembler.stats.fragments_dropped, 1)

        expiry_ns = START_NS + TTL_NS + 1
        self.assertEqual(reassembler.sweep(now_ns=expiry_ns), 0)
        self.assertIsNone(reassembler.add(fragments[0], now_ns=expiry_ns + 1))
        self.assertEqual(reassembler.stats.fragments_received, 3)

    def test_missing_fragment_expires_with_injected_clock(self) -> None:
        stats = FragmentStats()
        reassembler = FragmentReassembler(stats=stats)
        first = _parsed(_fragments(b"m" * 600)[0])
        self.assertIsNone(reassembler.add(first, now_ns=START_NS))
        self.assertEqual(reassembler.sweep(now_ns=START_NS + TTL_NS - 1), 0)
        self.assertEqual(reassembler.sweep(now_ns=START_NS + TTL_NS), 1)
        self.assertEqual(stats.reassembly_timeouts, 1)
        self.assertEqual(stats.messages_reassembled, 0)

    def test_receive_validation_rejects_bad_inputs(self) -> None:
        no_flag = _subheader_packet(0, 1, flags=Flag.NONE)
        short = RJDAPPacket(
            msg_type=MessageType.TASK_DISPATCH,
            flags=Flag.FRAG_MORE,
            worker_id=7,
            task_id=1,
            attempt_num=1,
            fence_token=1,
            payload=b"\x00\x00",
        )
        invalid_cases = (
            no_flag,
            short,
            _subheader_packet(0, 0),
            _subheader_packet(2, 2),
            _subheader_packet(0, MAX_FRAGMENT_COUNT + 1),
        )
        for packet in invalid_cases:
            with self.subTest(flags=packet.flags, payload=packet.payload[:4]):
                reassembler = FragmentReassembler(stats=FragmentStats())
                with self.assertRaises(ProtocolError):
                    reassembler.add(packet, now_ns=START_NS)
                self.assertEqual(reassembler.stats.fragments_dropped, 1)

        reassembler = FragmentReassembler(stats=FragmentStats())
        self.assertIsNone(
            reassembler.add(_subheader_packet(0, 2), now_ns=START_NS)
        )
        with self.assertRaises(ProtocolError):
            reassembler.add(_subheader_packet(1, 3), now_ns=START_NS + 1)

    def test_two_interleaved_messages_with_different_task_ids_and_fences(self) -> None:
        payload_one = b"A" * 600
        payload_two = b"B" * 700
        one = [_parsed(p) for p in _fragments(payload_one, task_id=10, fence_token=1)]
        two = [_parsed(p) for p in _fragments(payload_two, task_id=11, fence_token=2)]
        reassembler = FragmentReassembler()
        for packet in (one[0], two[0], one[1], two[1]):
            result = reassembler.add(packet, now_ns=START_NS)
            if packet.task_id == 10 and packet == one[1]:
                self.assertIsNotNone(result)
                self.assertEqual(result.payload, payload_one)
                self.assertEqual(result.fence_token, 1)
            if packet.task_id == 11 and packet == two[1]:
                self.assertIsNotNone(result)
                self.assertEqual(result.payload, payload_two)
                self.assertEqual(result.fence_token, 2)

    def test_corrupt_fragment_crc_dropped(self) -> None:
        corrupt = bytearray(_fragments(b"c" * 600)[0].to_bytes())
        corrupt[HEADER_SIZE + FRAG_SUBHEADER_SIZE + 2] ^= 0xFF
        with self.assertRaises(ProtocolError):
            RJDAPPacket.from_bytes(bytes(corrupt))

        reassembler = FragmentReassembler()
        fragments = [_parsed(p) for p in _fragments(b"v" * 600)]
        self.assertIsNone(reassembler.add(fragments[0], now_ns=START_NS))
        self.assertIsNotNone(reassembler.add(fragments[1], now_ns=START_NS))
        self.assertEqual(reassembler.stats.messages_reassembled, 1)

    def test_loopback_protocol_fragment_reassemble(self) -> None:
        cases = (
            (MessageType.TASK_DISPATCH, bytes(range(256)) * 4),
            (MessageType.TASK_RESULT, b"result" * 150),
        )
        for msg_type, payload in cases:
            with self.subTest(msg_type=msg_type):
                packets = [
                    _parsed(p)
                    for p in fragment_payload(
                        msg_type=msg_type,
                        payload=payload,
                        worker_id=7,
                        task_id=42,
                        attempt_num=2,
                        fence_token=3,
                    )
                ]
                reassembler = FragmentReassembler()
                result = None
                for packet in reversed(packets):
                    result = reassembler.add(packet, now_ns=START_NS)
                self.assertIsNotNone(result)
                self.assertEqual(result.msg_type, msg_type)
                self.assertEqual(result.payload, payload)

    def test_sixteen_byte_path_unchanged(self) -> None:
        core = TaskDispatchPayload(
            range_start=0, range_end=64, target_prefix=0, seed=42
        )
        raw = RJDAPPacket(
            msg_type=MessageType.TASK_DISPATCH,
            flags=Flag.NONE,
            worker_id=1,
            task_id=1,
            attempt_num=1,
            fence_token=1,
            payload=core.pack(),
        ).to_bytes()
        self.assertEqual(len(raw), 36)
        parsed = RJDAPPacket.from_bytes(raw)
        self.assertEqual(TaskDispatchPayload.unpack(parsed.payload), core)

        extended = core.pack() + b"x"
        with self.assertRaises(ProtocolError):
            TaskDispatchPayload.unpack(extended)
        unpacked_core, blob = TaskDispatchPayload.unpack_prefix(extended)
        self.assertEqual(unpacked_core, core)
        self.assertEqual(blob, b"x")

    def test_fragment_metrics_and_caps(self) -> None:
        expected_keys = {
            "fragments_sent",
            "messages_fragmented",
            "fragments_received",
            "messages_reassembled",
            "fragments_dropped",
            "reassembly_timeouts",
        }
        self.assertEqual(set(asdict(FragmentStats())), expected_keys)

        send_stats = FragmentStats()
        packets = fragment_payload(
            msg_type=MessageType.TASK_DISPATCH,
            payload=b"x" * 600,
            stats=send_stats,
        )
        self.assertEqual(send_stats.messages_fragmented, 1)
        self.assertEqual(send_stats.fragments_sent, 0)
        self.assertEqual(len(packets), 2)

        stats = FragmentStats()
        reassembler = FragmentReassembler(stats=stats)
        fragments = [_parsed(p) for p in packets]
        self.assertIsNone(reassembler.add(fragments[0], now_ns=START_NS))
        self.assertIsNotNone(reassembler.add(fragments[1], now_ns=START_NS))
        reassembler.add(fragments[0], now_ns=START_NS)
        incomplete = _parsed(_fragments(b"y" * 600, task_id=99)[0])
        reassembler.add(incomplete, now_ns=START_NS)
        reassembler.sweep(now_ns=START_NS + TTL_NS)
        self.assertEqual(stats.fragments_received, 3)
        self.assertEqual(stats.messages_reassembled, 1)
        self.assertEqual(stats.fragments_dropped, 1)
        self.assertEqual(stats.reassembly_timeouts, 1)

        buffer_reassembler = FragmentReassembler(stats=FragmentStats())
        for task_id in range(1, MAX_REASSEMBLY_BUFFERS + 1):
            packet = _parsed(
                _fragments(b"z" * 600, task_id=task_id)[0]
            )
            self.assertIsNone(buffer_reassembler.add(packet, now_ns=START_NS))
        with self.assertRaises(ProtocolError):
            overflow = _parsed(_fragments(b"z" * 600, task_id=999)[0])
            buffer_reassembler.add(overflow, now_ns=START_NS)

        tombstone_reassembler = FragmentReassembler()
        for task_id in range(1, MAX_REASSEMBLY_TOMBSTONES + 3):
            message_fragments = [
                _parsed(p) for p in _fragments(b"q" * 600, task_id=task_id)
            ]
            for packet in message_fragments:
                tombstone_reassembler.add(packet, now_ns=START_NS)
        self.assertLessEqual(
            len(tombstone_reassembler._completed), MAX_REASSEMBLY_TOMBSTONES
        )

    def test_buffer_cap_presweeps_expired_buffers(self) -> None:
        stats = FragmentStats()
        reassembler = FragmentReassembler(stats=stats)
        for task_id in range(1, MAX_REASSEMBLY_BUFFERS + 1):
            packet = _parsed(_fragments(b"e" * 600, task_id=task_id)[0])
            self.assertIsNone(reassembler.add(packet, now_ns=START_NS))

        # After TTL elapses, adding a new message should sweep expired buffers first
        new_frags = [_parsed(p) for p in _fragments(b"n" * 600, task_id=999)]
        self.assertIsNone(reassembler.add(new_frags[0], now_ns=START_NS + TTL_NS))
        self.assertEqual(stats.reassembly_timeouts, MAX_REASSEMBLY_BUFFERS)
        self.assertEqual(stats.fragments_dropped, 0)

        reassembled = reassembler.add(new_frags[1], now_ns=START_NS + TTL_NS + 1)
        self.assertIsNotNone(reassembled)
        self.assertEqual(reassembled.payload, b"n" * 600)
        self.assertEqual(stats.messages_reassembled, 1)

    def test_reassembly_preserves_non_retransmit_flags(self) -> None:
        cases = (
            Flag.SYN,
            Flag.ACK | Flag.COMMITTED,
            Flag.SYN | Flag.ACK | Flag.RETRANSMIT,
            Flag.ERR | Flag.SHUTDOWN,
        )
        for flags in cases:
            with self.subTest(flags=flags):
                payload = b"f" * 600
                frags = [_parsed(p) for p in _fragments(payload, flags=flags)]
                reassembler = FragmentReassembler()
                self.assertIsNone(reassembler.add(frags[0], now_ns=START_NS))
                reassembled = reassembler.add(frags[1], now_ns=START_NS + 1)
                self.assertIsNotNone(reassembled)
                self.assertEqual(reassembled.flags, flags)
                self.assertFalse(reassembled.flags & Flag.FRAG_MORE)


class TestWorkerFragmentation(unittest.TestCase):
    def test_malformed_fragment_logged_once(self) -> None:
        worker = WorkerNodeClient(
            worker_id=7,
            server_host="127.0.0.1",
            server_port=9999,
        )
        worker._send_packet = lambda packet, note="": True
        log_calls: list[dict[str, object]] = []
        original_log = worker.logger.log_packet

        def capture_log(**kwargs: object) -> None:
            log_calls.append(kwargs)
            original_log(**kwargs)

        worker.logger.log_packet = capture_log
        try:
            bad = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.FRAG_MORE,
                worker_id=7,
                task_id=1,
                attempt_num=1,
                fence_token=0,
                payload=b"\x00",
            )
            worker.handle_datagram(
                bad.to_bytes(),
                ("127.0.0.1", 9999),
            )
            statuses = [call["status"] for call in log_calls if call["direction"] == "RX"]
            self.assertEqual(statuses, ["DROP_MALFORMED"])
            self.assertEqual(worker.malformed_packets_dropped, 1)
            self.assertEqual(worker.fragment_stats.fragments_dropped, 1)
        finally:
            worker.close()

    def test_worker_handle_datagram_fragmented_task_dispatch_echoes_lease(self) -> None:
        for flags in (Flag.NONE, Flag.RETRANSMIT):
            with self.subTest(flags=flags):
                worker = WorkerNodeClient(
                    worker_id=7,
                    server_host="127.0.0.1",
                    server_port=9999,
                )
                sent: list[tuple[RJDAPPacket, str]] = []

                def capture(packet: RJDAPPacket, note: str = "") -> bool:
                    sent.append((packet, note))
                    return True

                worker._send_packet = capture
                try:
                    core = TaskDispatchPayload(
                        range_start=0, range_end=8, target_prefix=0, seed=1
                    )
                    packets = fragment_payload(
                        msg_type=MessageType.TASK_DISPATCH,
                        payload=core.pack() + b"x" * 600,
                        flags=flags,
                        worker_id=7,
                        task_id=123,
                        attempt_num=4,
                        fence_token=9,
                    )
                    for packet in packets:
                        worker.handle_datagram(
                            packet.to_bytes(), ("127.0.0.1", 9999)
                        )

                    self.assertEqual(worker.tasks_executed, 1)
                    self.assertEqual(worker.fragment_stats.messages_reassembled, 1)
                    self.assertEqual(len(sent), 1)
                    result, _note = sent[0]
                    self.assertEqual(result.msg_type, MessageType.TASK_RESULT)
                    self.assertEqual(result.attempt_num, 4)
                    self.assertEqual(result.fence_token, 9)
                finally:
                    worker.close()

    def test_fragment_outcomes_set_last_outcome_and_log_note(self) -> None:
        worker = WorkerNodeClient(
            worker_id=7,
            server_host="127.0.0.1",
            server_port=9999,
        )
        worker._send_packet = lambda packet, note="": True
        log_calls: list[dict[str, object]] = []
        original_log = worker.logger.log_packet

        def capture_log(**kwargs: object) -> None:
            log_calls.append(kwargs)
            original_log(**kwargs)

        worker.logger.log_packet = capture_log
        try:
            core = TaskDispatchPayload(range_start=0, range_end=8, target_prefix=0, seed=1)
            packets = fragment_payload(
                msg_type=MessageType.TASK_DISPATCH,
                payload=core.pack() + b"x" * 600,
                worker_id=7,
                task_id=11,
                attempt_num=1,
                fence_token=1,
            )
            self.assertEqual(len(packets), 2)
            steps = [
                ("FRAG_PARTIAL", 0),  # first of two fragments
                ("FRAG_DUP", 0),  # equal duplicate before completion
                ("FRAG_COMPLETE", 1),  # final fragment delivered
                ("FRAG_TOMBSTONED", 0),  # replay after completion
            ]
            for expected, index in steps:
                with self.subTest(outcome=expected):
                    before = len(log_calls)
                    worker.handle_datagram(packets[index].to_bytes(), ("127.0.0.1", 9999))
                    rx = [c for c in log_calls[before:] if c["direction"] == "RX"]
                    self.assertEqual(len(rx), 1)
                    self.assertEqual(rx[0]["status"], "VALID")
                    self.assertEqual(rx[0].get("note"), expected)
                    self.assertEqual(worker.fragment_reassembler.last_outcome, expected)
        finally:
            worker.close()

    def test_worker_rejects_crc_valid_17_byte_unfragmented_dispatch(self) -> None:
        worker = WorkerNodeClient(
            worker_id=7,
            server_host="127.0.0.1",
            server_port=9999,
        )
        sent: list[RJDAPPacket] = []
        worker._send_packet = lambda packet, note="": sent.append(packet) or True
        try:
            core = TaskDispatchPayload(
                range_start=0, range_end=8, target_prefix=0, seed=1
            )
            packet = RJDAPPacket(
                msg_type=MessageType.TASK_DISPATCH,
                flags=Flag.NONE,
                worker_id=7,
                task_id=123,
                attempt_num=4,
                fence_token=9,
                payload=core.pack() + b"x",
            )
            worker.handle_datagram(packet.to_bytes(), ("127.0.0.1", 9999))
            self.assertEqual(worker.tasks_executed, 0)
            self.assertEqual(worker.malformed_packets_dropped, 1)
            self.assertEqual(worker.fragment_stats.fragments_received, 0)
            self.assertEqual(sent, [])
        finally:
            worker.close()


class TestServerFragmentation(unittest.TestCase):
    def test_server_dispatch_fragments_extended_task_dispatch(self) -> None:
        from rjdap.protocol import WorkerJoinPayload

        hub = CommandHubServer(
            host="127.0.0.1",
            port=0,
            total_tasks=1,
            min_workers=1,
            timeout_ms=200,
            seed=42,
        )
        server_raw: list[bytes] = []

        class _CapturingSocket:
            def sendto(self, raw: bytes, dst: tuple[str, int]) -> int:
                server_raw.append(raw)
                return len(raw)

        real_sock = hub.sock
        hub.sock = _CapturingSocket()
        worker = WorkerNodeClient(
            worker_id=7,
            server_host="127.0.0.1",
            server_port=9999,
        )
        worker_sent: list[RJDAPPacket] = []
        worker._send_packet = lambda packet, note="": worker_sent.append(packet) or True
        addr = ("127.0.0.1", 50007)
        try:
            hub.tasks[1].dispatch_blob = b"x" * 600
            join_packet = RJDAPPacket(
                msg_type=MessageType.WORKER_JOIN,
                flags=Flag.SYN,
                worker_id=7,
                task_id=0,
                attempt_num=0,
                fence_token=0,
                payload=WorkerJoinPayload(1, 1, 50007).pack(),
            )
            hub.handle_datagram(join_packet.to_bytes(), addr)

            parsed_server_packets = [RJDAPPacket.from_bytes(raw) for raw in server_raw]
            dispatch_packets = [
                packet
                for packet in parsed_server_packets
                if packet.msg_type == MessageType.TASK_DISPATCH
            ]
            self.assertEqual(len(dispatch_packets), 2)
            self.assertTrue(all(p.flags & Flag.FRAG_MORE for p in dispatch_packets))
            self.assertEqual(hub.fragment_stats.messages_fragmented, 1)
            self.assertEqual(hub.fragment_stats.fragments_sent, 2)

            for packet in dispatch_packets:
                worker.handle_datagram(packet.to_bytes(), addr)
            self.assertEqual(worker.tasks_executed, 1)
            self.assertEqual(worker.fragment_stats.messages_reassembled, 1)
            self.assertEqual(len(worker_sent), 1)

            hub.handle_datagram(worker_sent[0].to_bytes(), addr)
            self.assertEqual(len(hub.committed_ledger), 1)
        finally:
            hub.sock = real_sock
            worker.close()
            hub.close()


if __name__ == "__main__":
    unittest.main()
