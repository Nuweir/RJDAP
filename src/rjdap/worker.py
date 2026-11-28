"""Worker compute node UDP client for RJDAP-LF v1."""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
import signal
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Optional

from .protocol import (
    FRAG_BUFFER_TTL_SEC,
    MAX_DATAGRAM_SIZE,
    AckResultPayload,
    Flag,
    FragmentReassembler,
    FragmentStats,
    HeartbeatPayload,
    MessageType,
    MessageView,
    PacketLogger,
    ProtocolError,
    RJDAPPacket,
    ReassembledMessage,
    TaskDispatchPayload,
    TaskResultPayload,
    WorkerJoinPayload,
    execute_task_computation,
    fragment_payload,
)


# ==============================================================================
# Worker State and Client
# ==============================================================================


@dataclass
class PendingResultEntry:
    task_id: int
    attempt_num: int
    fence_token: int
    result: TaskResultPayload
    last_sent_at: float
    retransmissions: int = 0


class WorkerNodeClient:
    """Stateless-task UDP worker node with local result retention and ACK-driven cache eviction."""

    def __init__(
        self,
        worker_id: int,
        server_host: str = "127.0.0.1",
        server_port: int = 9999,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
        retransmit_ms: int = 100,
        heartbeat_ms: int = 500,
        max_retransmissions: int = 8,
        max_retransmit_ms: int = 1000,
        log_path: Optional[Path] = None,
        summary_path: Optional[Path] = None,
    ) -> None:
        if not (1 <= worker_id <= 0xFFFF):
            raise ValueError("worker_id must be in 1..65535")

        self.worker_id = worker_id
        self.server_addr = (server_host, server_port)
        self.retransmit_sec = retransmit_ms / 1000.0
        self.max_retransmissions = max(0, max_retransmissions)
        self.max_retransmit_sec = max(self.retransmit_sec, max_retransmit_ms / 1000.0)
        self.heartbeat_sec = heartbeat_ms / 1000.0
        self.summary_path = summary_path

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_host, bind_port))
        self.sock.settimeout(0.02)
        self.bound_address: tuple[str, int] = self.sock.getsockname()

        self.logger = PacketLogger(role=f"WORKER_{worker_id}", log_path=log_path)

        self.fragment_stats = FragmentStats()
        self.fragment_reassembler = FragmentReassembler(
            ttl_sec=FRAG_BUFFER_TTL_SEC,
            stats=self.fragment_stats,
        )

        self.registered: bool = False
        self.should_stop: bool = False
        self.last_join_sent: float = 0.0
        self.join_retries: int = 0
        self.last_heartbeat_sent: float = 0.0

        self.completed_cache: dict[int, TaskResultPayload] = {}
        self.unacked_results: dict[int, PendingResultEntry] = {}
        self.result_blob: bytes = b""
        self._highest_task_lease: dict[int, tuple[int, int]] = {}
        self._active_task_id: Optional[int] = None
        self._active_attempt_num: int = 0
        self._active_fence_token: int = 0

        self.tasks_executed: int = 0
        self.acks_received: int = 0
        self.result_retransmissions: int = 0
        self.abandoned_results: int = 0
        self.malformed_packets_dropped: int = 0
        self.compute_time_ns_total: int = 0

        self.socket_errors_handled: int = 0
        self.socket_send_errors: int = 0
        self.socket_recv_errors: int = 0
        self.last_socket_error: Optional[str] = None

        self.started_at_ns: Optional[int] = None
        self.first_task_ns: Optional[int] = None
        self.last_active_ns: Optional[int] = None
        self.shutdown_ns: Optional[int] = None

    # ==========================================================================
    # Socket Resilience and Transport
    # ==========================================================================

    @staticmethod
    def _describe_socket_error(exc: OSError) -> str:
        """Return an underscore-only token safe for the packet-log note grammar."""
        winerror = getattr(exc, "winerror", None)
        errno_val = getattr(exc, "errno", None)
        name = type(exc).__name__
        if winerror is not None:
            return f"{name}_{winerror}"
        if errno_val is not None:
            return f"{name}_{errno_val}"
        return name

    def _note_socket_error(self, kind: str, exc: OSError) -> None:
        self.socket_errors_handled += 1
        if kind == "send":
            self.socket_send_errors += 1
        else:
            self.socket_recv_errors += 1
        self.last_socket_error = f"{kind}_{self._describe_socket_error(exc)}"

    def _send_packet(self, packet: RJDAPPacket, note: str = "") -> bool:
        raw = packet.to_bytes()
        try:
            self.sock.sendto(raw, self.server_addr)
        except OSError as exc:
            self._note_socket_error("send", exc)
            desc = self._describe_socket_error(exc)
            err_note = f"{note}_SEND_ERROR_{desc}" if note else f"SEND_ERROR_{desc}"
            self.logger.log_packet(
                direction="TX",
                src=self.bound_address,
                dst=self.server_addr,
                packet=packet,
                raw_len=len(raw),
                status="SEND_ERROR",
                note=err_note,
            )
            return False
        self.logger.log_packet(
            direction="TX",
            src=self.bound_address,
            dst=self.server_addr,
            packet=packet,
            raw_len=len(raw),
            status="OK",
            note=note,
        )
        return True

    def send_worker_join(self, is_retry: bool = False) -> None:
        join_payload = WorkerJoinPayload(
            capabilities=1,
            max_concurrency=1,
            listen_port=self.bound_address[1],
        )
        flags = Flag.SYN | (Flag.RETRANSMIT if is_retry else Flag.NONE)
        pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=flags,
            worker_id=self.worker_id,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=join_payload.pack(),
        )
        self.last_join_sent = time.monotonic()
        if self._send_packet(pkt, note="WORKER_JOIN_SYN") and is_retry:
            self.join_retries += 1

    def _current_heartbeat_state(self) -> tuple[int, int, int, int]:
        """Return (active_task_id, attempt_num, fence_token, load_pct) for live heartbeats."""
        if self._active_task_id is not None:
            return (
                self._active_task_id,
                self._active_attempt_num,
                self._active_fence_token,
                100,
            )
        if self.unacked_results:
            latest = next(reversed(self.unacked_results.values()))
            return (latest.task_id, latest.attempt_num, latest.fence_token, 100)
        return (0, 0, 0, 0)

    def send_heartbeat(self) -> None:
        now_ms = int(time.monotonic() * 1000) & 0xFFFFFFFF
        active_task_id, attempt_num, fence_token, load_pct = self._current_heartbeat_state()
        hb = HeartbeatPayload(
            timestamp_ms=now_ms,
            active_task_id=active_task_id,
            load_pct=load_pct,
        )
        pkt = RJDAPPacket(
            msg_type=MessageType.HEARTBEAT,
            flags=Flag.NONE,
            worker_id=self.worker_id,
            task_id=active_task_id,
            attempt_num=attempt_num,
            fence_token=fence_token,
            payload=hb.pack(),
        )
        self.last_heartbeat_sent = time.monotonic()
        self._send_packet(pkt, note="WORKER_HEARTBEAT")

    # ==========================================================================
    # Datagram Ingress and Reassembly
    # ==========================================================================

    def _log_rx(
        self,
        addr: tuple[str, int],
        packet: Optional[RJDAPPacket],
        raw_len: int,
        status: str,
        note: str = "",
    ) -> None:
        self.logger.log_packet(
            direction="RX",
            src=addr,
            dst=self.bound_address,
            packet=packet,
            raw_len=raw_len,
            status=status,
            note=note,
        )

    def handle_datagram(self, raw: bytes, addr: tuple[str, int]) -> None:
        raw_len = len(raw)
        try:
            packet = RJDAPPacket.from_bytes(raw)
        except ProtocolError as exc:
            self.malformed_packets_dropped += 1
            self._log_rx(addr, None, raw_len, status="DROP_MALFORMED", note=str(exc))
            return

        if packet.worker_id != self.worker_id:
            self.malformed_packets_dropped += 1
            self._log_rx(addr, packet, raw_len, status="WRONG_WORKER_ID")
            return

        if packet.flags & Flag.FRAG_MORE:
            try:
                reassembled = self.fragment_reassembler.add(packet)
            except ProtocolError as exc:
                self.malformed_packets_dropped += 1
                self._log_rx(addr, packet, raw_len, status="DROP_MALFORMED", note=str(exc))
                return
            if reassembled is None:
                self._log_rx(
                    addr,
                    packet,
                    raw_len,
                    status="VALID",
                    note=self.fragment_reassembler.last_outcome,
                )
                return
            message: MessageView = reassembled
        else:
            message = MessageView.from_packet(packet)

        frag_note = (
            self.fragment_reassembler.last_outcome
            if isinstance(message, ReassembledMessage)
            else ""
        )
        rx_context = (addr, packet, raw_len, frag_note)

        if message.msg_type == MessageType.WORKER_JOIN and (message.flags & Flag.ACK):
            try:
                WorkerJoinPayload.unpack(message.payload)
            except ProtocolError as exc:
                self.malformed_packets_dropped += 1
                self._log_rx(addr, packet, raw_len, status="DROP_MALFORMED", note=str(exc))
                return
            self._log_rx(addr, packet, raw_len, status="VALID", note=frag_note)
            self.registered = True
            self.join_retries = 0
            self.last_heartbeat_sent = time.monotonic()
        elif message.msg_type == MessageType.HEARTBEAT:
            try:
                HeartbeatPayload.unpack(message.payload)
            except ProtocolError as exc:
                self.malformed_packets_dropped += 1
                self._log_rx(addr, packet, raw_len, status="DROP_MALFORMED", note=str(exc))
                return
            self._log_rx(addr, packet, raw_len, status="VALID", note=frag_note)
            if message.flags & Flag.SHUTDOWN:
                if self.shutdown_ns is None:
                    self.shutdown_ns = time.perf_counter_ns()
                self.unacked_results.clear()
                self.should_stop = True
        elif message.msg_type == MessageType.TASK_DISPATCH:
            self._handle_task_dispatch(message, rx_context=rx_context)
        elif message.msg_type == MessageType.ACK_RESULT:
            self._handle_ack_result(message, rx_context=rx_context)
        else:
            self.malformed_packets_dropped += 1
            self._log_rx(
                addr,
                packet,
                raw_len,
                status="UNEXPECTED_TYPE",
                note=f"Worker does not accept {message.msg_type.name}",
            )

    # ==========================================================================
    # Task Execution and ACK Handling
    # ==========================================================================

    def _send_result_packets(
        self,
        *,
        task_id: int,
        attempt_num: int,
        fence_token: int,
        payload_bytes: bytes,
        flags: Flag,
        note: str,
    ) -> bool:
        packets = fragment_payload(
            msg_type=MessageType.TASK_RESULT,
            payload=payload_bytes,
            flags=flags,
            worker_id=self.worker_id,
            task_id=task_id,
            attempt_num=attempt_num,
            fence_token=fence_token,
            stats=self.fragment_stats,
        )
        all_sent = True
        for pkt in packets:
            if self._send_packet(pkt, note=note):
                if pkt.flags & Flag.FRAG_MORE:
                    self.fragment_stats.fragments_sent += 1
            else:
                all_sent = False
        return all_sent

    def _handle_task_dispatch(
        self,
        message: MessageView,
        *,
        rx_context: Optional[tuple[tuple[str, int], RJDAPPacket, int, str]] = None,
    ) -> None:
        try:
            if isinstance(message, ReassembledMessage):
                dispatch, _blob = TaskDispatchPayload.unpack_prefix(message.payload)
            else:
                dispatch = TaskDispatchPayload.unpack(message.payload)
        except ProtocolError as exc:
            self.malformed_packets_dropped += 1
            if rx_context is not None:
                ctx_addr, raw_pkt, raw_len, _ = rx_context
                self._log_rx(ctx_addr, raw_pkt, raw_len, status="DROP_MALFORMED", note=str(exc))
            return

        if rx_context is not None:
            ctx_addr, raw_pkt, raw_len, frag_note = rx_context
            self._log_rx(ctx_addr, raw_pkt, raw_len, status="VALID", note=frag_note)

        self.registered = True
        self.join_retries = 0
        dispatch_rx_ns = time.perf_counter_ns()
        if self.first_task_ns is None:
            self.first_task_ns = dispatch_rx_ns

        task_id = message.task_id
        lease = (message.fence_token, message.attempt_num)
        prev_lease = self._highest_task_lease.get(task_id)
        if prev_lease is not None and lease < prev_lease:
            return
        existing_pending = self.unacked_results.get(task_id)
        if existing_pending is not None and lease < (
            existing_pending.fence_token,
            existing_pending.attempt_num,
        ):
            return
        self._highest_task_lease[task_id] = lease

        self._active_task_id = task_id
        self._active_attempt_num = message.attempt_num
        self._active_fence_token = message.fence_token
        try:
            if task_id in self.completed_cache:
                result_payload = self.completed_cache[task_id]
                res_flags = Flag.RETRANSMIT
            else:
                t0 = time.perf_counter_ns()
                result_payload = execute_task_computation(task_id=task_id, dispatch=dispatch)
                self.compute_time_ns_total += time.perf_counter_ns() - t0
                self.completed_cache[task_id] = result_payload
                self.tasks_executed += 1
                res_flags = Flag.NONE
        finally:
            self._active_task_id = None
            self._active_attempt_num = 0
            self._active_fence_token = 0

        now = time.monotonic()
        self.unacked_results[task_id] = PendingResultEntry(
            task_id=task_id,
            attempt_num=message.attempt_num,
            fence_token=message.fence_token,
            result=result_payload,
            last_sent_at=now,
        )

        if self._send_result_packets(
            task_id=task_id,
            attempt_num=message.attempt_num,
            fence_token=message.fence_token,
            payload_bytes=result_payload.pack() + self.result_blob,
            flags=res_flags,
            note="TASK_RESULT_SUBMIT",
        ):
            self.last_active_ns = time.perf_counter_ns()

    def _handle_ack_result(
        self,
        message: MessageView,
        *,
        rx_context: Optional[tuple[tuple[str, int], RJDAPPacket, int, str]] = None,
    ) -> None:
        try:
            ack = AckResultPayload.unpack(message.payload)
            if ack.status_code not in (0, 1, 2):
                raise ProtocolError(f"Invalid ACK_RESULT status_code: {ack.status_code}")
        except ProtocolError as exc:
            self.malformed_packets_dropped += 1
            if rx_context is not None:
                ctx_addr, raw_pkt, raw_len, _ = rx_context
                self._log_rx(ctx_addr, raw_pkt, raw_len, status="DROP_MALFORMED", note=str(exc))
            return

        if rx_context is not None:
            ctx_addr, raw_pkt, raw_len, frag_note = rx_context
            self._log_rx(ctx_addr, raw_pkt, raw_len, status="VALID", note=frag_note)

        self.acks_received += 1
        entry = self.unacked_results.get(message.task_id)
        if entry is not None:
            is_stale = bool(message.flags & Flag.STALE_FENCE) or ack.status_code == 2
            if is_stale:
                if entry.attempt_num <= message.attempt_num and entry.fence_token <= message.fence_token:
                    self.unacked_results.pop(message.task_id, None)
            elif message.fence_token >= entry.fence_token:
                self.unacked_results.pop(message.task_id, None)
        self.last_active_ns = time.perf_counter_ns()

    # ==========================================================================
    # Backoff Timers and Event Loop
    # ==========================================================================

    def _check_timers(self) -> None:
        self.fragment_reassembler.sweep()
        now = time.monotonic()
        if not self.registered:
            join_backoff = min(
                self.max_retransmit_sec,
                self.retransmit_sec * (2 ** min(self.join_retries, 4)),
            )
            if (now - self.last_join_sent) >= join_backoff:
                self.send_worker_join(is_retry=True)
            return

        for task_id, entry in list(self.unacked_results.items()):
            backoff = min(
                self.max_retransmit_sec,
                self.retransmit_sec * (2 ** min(entry.retransmissions, 6)),
            )
            if (now - entry.last_sent_at) >= backoff:
                if entry.retransmissions >= self.max_retransmissions:
                    del self.unacked_results[task_id]
                    self.abandoned_results += 1
                    continue
                entry.last_sent_at = now
                next_retx = entry.retransmissions + 1
                if self._send_result_packets(
                    task_id=entry.task_id,
                    attempt_num=entry.attempt_num,
                    fence_token=entry.fence_token,
                    payload_bytes=entry.result.pack() + self.result_blob,
                    flags=Flag.RETRANSMIT,
                    note=f"TASK_RESULT_RETX_{next_retx}",
                ):
                    entry.retransmissions = next_retx
                    self.result_retransmissions += 1

        if (now - self.last_heartbeat_sent) >= self.heartbeat_sec:
            self.send_heartbeat()

    def get_summary(self) -> dict[str, Any]:
        now_ns = time.perf_counter_ns()
        total_runtime_ms = (
            max(0.0, (now_ns - self.started_at_ns) / 1_000_000.0)
            if self.started_at_ns is not None
            else 0.0
        )
        compute_ms = self.compute_time_ns_total / 1_000_000.0

        if self.first_task_ns is not None:
            session_end_ns = self.shutdown_ns or self.last_active_ns or now_ns
            active_session_ns = max(0, session_end_ns - self.first_task_ns)
            active_session_ms = active_session_ns / 1_000_000.0
            idle_ms = max(0.0, active_session_ms - compute_ms)
        else:
            active_session_ms = 0.0
            idle_ms = 0.0

        return {
            "worker_id": self.worker_id,
            "registered": self.registered,
            "tasks_executed": self.tasks_executed,
            "acks_received": self.acks_received,
            "result_retransmissions": self.result_retransmissions,
            "abandoned_results": self.abandoned_results,
            "malformed_packets_dropped": self.malformed_packets_dropped,
            "compute_time_ms": round(compute_ms, 3),
            "active_session_ms": round(active_session_ms, 3),
            "worker_idle_time_ms": round(idle_ms, 3),
            "total_runtime_ms": round(total_runtime_ms, 3),
            "socket_errors_handled": self.socket_errors_handled,
            "socket_send_errors": self.socket_send_errors,
            "socket_recv_errors": self.socket_recv_errors,
            "last_socket_error": self.last_socket_error,
            **asdict(self.fragment_stats),
        }

    def run(self, max_runtime_sec: float = 30.0) -> dict[str, Any]:
        start_wall = time.monotonic()
        self.started_at_ns = time.perf_counter_ns()
        self.send_worker_join(is_retry=False)

        recv_error_streak = 0
        try:
            while not self.should_stop and (time.monotonic() - start_wall) < max_runtime_sec:
                try:
                    raw, addr = self.sock.recvfrom(MAX_DATAGRAM_SIZE + 64)
                except socket.timeout:
                    recv_error_streak = 0
                except OSError as exc:
                    recv_error_streak += 1
                    self._note_socket_error("recv", exc)
                    if recv_error_streak > 3:
                        time.sleep(min(0.05, 0.005 * recv_error_streak))
                else:
                    recv_error_streak = 0
                    self.handle_datagram(raw, addr)
                self._check_timers()
        finally:
            summary = self.get_summary()
            if self.summary_path is not None:
                self.summary_path.parent.mkdir(parents=True, exist_ok=True)
                self.summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            self.close()
        return summary

    def close(self) -> None:
        self.logger.close()
        try:
            self.sock.close()
        except OSError:
            pass


# ==============================================================================
# CLI Entrypoint
# ==============================================================================


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="RJDAP-LF v1 UDP Worker Client")
    parser.add_argument("--worker-id", type=int, required=True, help="Unique 16-bit Worker ID")
    parser.add_argument("--server-host", default="127.0.0.1", help="Command Hub IP address")
    parser.add_argument("--server-port", type=int, default=9999, help="Command Hub UDP port")
    parser.add_argument("--bind-host", default="127.0.0.1", help="Local bind IP (default: 127.0.0.1)")
    parser.add_argument(
        "--retransmit-ms",
        type=int,
        default=100,
        help="Result retransmission timeout in ms (default: 100)",
    )
    parser.add_argument(
        "--max-retransmissions",
        type=int,
        default=8,
        help="Maximum retransmissions per unacknowledged task result (default: 8)",
    )
    parser.add_argument(
        "--max-retransmit-ms",
        type=int,
        default=1000,
        help="Maximum backoff interval for retransmissions in ms (default: 1000)",
    )
    parser.add_argument(
        "--heartbeat-ms",
        type=int,
        default=500,
        help="Heartbeat interval in ms (default: 500)",
    )
    parser.add_argument(
        "--max-runtime",
        type=float,
        default=30.0,
        help="Maximum worker runtime in seconds (default: 30.0)",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Packet log file path (default: logs/worker_<id>.log)",
    )
    parser.add_argument(
        "--summary-file",
        type=Path,
        default=None,
        help="Optional JSON file path to write worker metrics summary",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    log_path = args.log_file or Path(f"logs/worker_{args.worker_id}.log")
    worker = WorkerNodeClient(
        worker_id=args.worker_id,
        server_host=args.server_host,
        server_port=args.server_port,
        bind_host=args.bind_host,
        retransmit_ms=args.retransmit_ms,
        heartbeat_ms=args.heartbeat_ms,
        max_retransmissions=args.max_retransmissions,
        max_retransmit_ms=args.max_retransmit_ms,
        log_path=log_path,
        summary_path=args.summary_file,
    )
    summary = worker.run(max_runtime_sec=args.max_runtime)
    print(f"[WORKER {args.worker_id}] Summary: {json.dumps(summary)}", flush=True)
    return 0 if summary["registered"] else 1


if __name__ == "__main__":
    sys.exit(main())