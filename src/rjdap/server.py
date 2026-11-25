"""Command Hub UDP server for RJDAP-LF v1."""

from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from collections import deque
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from .metrics import (
    export_run_summary_csv,
    export_task_distribution_csv,
    summarize_latencies,
)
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
    fragment_payload,
)


# ==============================================================================
# Server State Models
# ==============================================================================


class TaskState(str, Enum):
    QUEUED = "QUEUED"
    IN_FLIGHT = "IN_FLIGHT"
    COMMITTED = "COMMITTED"


@dataclass
class TaskRecord:
    task_id: int
    dispatch_payload: TaskDispatchPayload
    state: TaskState = TaskState.QUEUED
    assigned_worker: Optional[int] = None
    attempt_num: int = 0
    fence_token: int = 0
    dispatched_at: float = 0.0
    first_dispatched_at: Optional[float] = None
    dispatch_blob: bytes = b""
    last_timed_out_worker: Optional[int] = None


@dataclass
class CommittedEntry:
    task_id: int
    worker_id: int
    attempt_num: int
    fence_token: int
    result: TaskResultPayload
    committed_at: float
    first_dispatched_at: float
    last_dispatched_at: float


@dataclass
class WorkerSession:
    worker_id: int
    address: tuple[str, int]
    capabilities: int
    max_concurrency: int
    registered_at: float
    last_seen: float
    active_task_id: Optional[int] = None
    completed_count: int = 0
    consecutive_timeouts: int = 0
    last_dispatched_at: float = 0.0


# ==============================================================================
# Command Hub Server
# ==============================================================================


class CommandHubServer:
    """Central UDP Command Hub managing worker registration, lease-fenced dispatch, and result aggregation."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 9999,
        total_tasks: int = 1000,
        min_workers: int = 4,
        timeout_ms: int = 200,
        range_size: int = 64,
        seed: int = 2026,
        log_path: Optional[Path] = None,
        summary_path: Optional[Path] = None,
        summary_csv_path: Optional[Path] = None,
        tasks_csv_path: Optional[Path] = None,
        run_id: str = "",
        scenario: str = "baseline",
        max_worker_timeouts: int = 3,
        worker_timeout_ms: Optional[int] = None,
        shutdown_linger_ms: int = 150,
        dispatch_blob_bytes: int = 0,
    ) -> None:
        self.host = host
        self.port = port
        self.total_tasks = total_tasks
        self.min_workers = min_workers
        self.timeout_ms = timeout_ms
        self.timeout_sec = timeout_ms / 1000.0
        self.max_timeout_sec = max(self.timeout_sec * 10.0, 2.0)
        self.max_worker_timeouts = max(1, max_worker_timeouts)
        effective_worker_timeout_ms = (
            worker_timeout_ms if worker_timeout_ms is not None else max(1500, timeout_ms * 3)
        )
        self.worker_timeout_sec = effective_worker_timeout_ms / 1000.0
        self.shutdown_linger_sec = max(0.0, shutdown_linger_ms / 1000.0)
        self.dispatch_blob_bytes = max(0, dispatch_blob_bytes)
        self.range_size = range_size
        self.seed = seed
        self.summary_path = summary_path
        self.summary_csv_path = summary_csv_path
        self.tasks_csv_path = tasks_csv_path
        self.run_id = run_id
        self.scenario = scenario

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.02)
        self.bound_address: tuple[str, int] = self.sock.getsockname()

        self.logger = PacketLogger(role="SERVER", log_path=log_path)

        self.fragment_stats = FragmentStats()
        self.fragment_reassembler = FragmentReassembler(
            ttl_sec=FRAG_BUFFER_TTL_SEC,
            stats=self.fragment_stats,
        )

        self.workers: dict[int, WorkerSession] = {}
        self.tasks: dict[int, TaskRecord] = {}
        self.pending_queue: deque[int] = deque()
        self.committed_ledger: dict[int, CommittedEntry] = {}

        self.srtt_sec: Optional[float] = None
        self.rttvar_sec: float = 0.0
        self._uncommitted_timeout_rounds: int = 0

        self.reassigned_task_count: int = 0
        self.duplicate_results_dropped: int = 0
        self.stale_results_fenced: int = 0
        self.malformed_packets_dropped: int = 0
        self.socket_errors_handled: int = 0
        self.socket_send_errors: int = 0
        self.socket_recv_errors: int = 0
        self.packets_tx: int = 0
        self.packets_rx: int = 0
        self.bytes_tx: int = 0
        self.bytes_rx: int = 0
        self.dispatch_started_at: Optional[float] = None
        self.completed_at: Optional[float] = None

        self._initialize_task_queue()

    def _initialize_task_queue(self) -> None:
        blob = (
            bytes((i % 251) for i in range(self.dispatch_blob_bytes))
            if self.dispatch_blob_bytes > 0
            else b""
        )
        for task_id in range(1, self.total_tasks + 1):
            start = (task_id - 1) * self.range_size
            end = start + self.range_size
            target_prefix = (self.seed + task_id) & 0xFF
            payload = TaskDispatchPayload(
                range_start=start,
                range_end=end,
                target_prefix=target_prefix,
                seed=self.seed,
            )
            self.tasks[task_id] = TaskRecord(
                task_id=task_id,
                dispatch_payload=payload,
                dispatch_blob=blob,
            )
            self.pending_queue.append(task_id)

    # ==========================================================================
    # Adaptive RTO and Worker Liveness
    # ==========================================================================

    @staticmethod
    def _describe_socket_error(exc: OSError) -> str:
        winerror = getattr(exc, "winerror", None)
        errno_val = getattr(exc, "errno", None)
        name = type(exc).__name__
        if winerror is not None:
            return f"{name}_{winerror}"
        if errno_val is not None:
            return f"{name}_{errno_val}"
        return name

    def _current_timeout_sec(self) -> float:
        if self.srtt_sec is None:
            backoff = self.timeout_sec * (2 ** min(self._uncommitted_timeout_rounds, 3))
            return min(self.max_timeout_sec, backoff)
        rto = self.srtt_sec + 4.0 * max(self.rttvar_sec, 0.001)
        return min(self.max_timeout_sec, max(self.timeout_sec, rto))

    def _update_rtt(self, sample_sec: float) -> None:
        sample = max(0.0, sample_sec)
        if self.srtt_sec is None:
            self.srtt_sec = sample
            self.rttvar_sec = sample / 2.0
        else:
            self.rttvar_sec = 0.75 * self.rttvar_sec + 0.25 * abs(self.srtt_sec - sample)
            self.srtt_sec = 0.875 * self.srtt_sec + 0.125 * sample

    def _is_worker_dead(self, session: WorkerSession, now: float) -> bool:
        return (
            session.consecutive_timeouts >= self.max_worker_timeouts
            or (now - session.last_seen) >= self.worker_timeout_sec
        )

    def _send_packet(self, packet: RJDAPPacket, dst: tuple[str, int], note: str = "") -> bool:
        raw = packet.to_bytes()
        try:
            self.sock.sendto(raw, dst)
        except OSError as exc:
            self.socket_errors_handled += 1
            self.socket_send_errors += 1
            desc = self._describe_socket_error(exc)
            err_note = f"{note}_SEND_ERROR_{desc}" if note else f"SEND_ERROR_{desc}"
            self.logger.log_packet(
                direction="TX",
                src=self.bound_address,
                dst=dst,
                packet=packet,
                raw_len=len(raw),
                status="SEND_ERROR",
                note=err_note,
            )
            return False
        self.packets_tx += 1
        self.bytes_tx += len(raw)
        self.logger.log_packet(
            direction="TX",
            src=self.bound_address,
            dst=dst,
            packet=packet,
            raw_len=len(raw),
            status="OK",
            note=note,
        )
        return True

    def _send_shutdown_to(self, worker_id: int, dst: tuple[str, int]) -> None:
        pkt = RJDAPPacket(
            msg_type=MessageType.HEARTBEAT,
            flags=Flag.SHUTDOWN,
            worker_id=worker_id,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=HeartbeatPayload(timestamp_ms=0, active_task_id=0, load_pct=0).pack(),
        )
        self._send_packet(pkt, dst, note="SERVER_SHUTDOWN")

    # ==========================================================================
    # Datagram Ingress and Reassembly
    # ==========================================================================

    def handle_datagram(self, raw: bytes, addr: tuple[str, int]) -> None:
        self.packets_rx += 1
        self.bytes_rx += len(raw)
        try:
            packet = RJDAPPacket.from_bytes(raw)
        except ProtocolError as exc:
            self.malformed_packets_dropped += 1
            self.logger.log_packet(
                direction="RX",
                src=addr,
                dst=self.bound_address,
                packet=None,
                raw_len=len(raw),
                status="DROP_MALFORMED",
                note=str(exc),
            )
            return

        if packet.flags & Flag.FRAG_MORE:
            try:
                reassembled = self.fragment_reassembler.add(packet)
            except ProtocolError as exc:
                self.malformed_packets_dropped += 1
                self.logger.log_packet(
                    direction="RX",
                    src=addr,
                    dst=self.bound_address,
                    packet=packet,
                    raw_len=len(raw),
                    status="DROP_MALFORMED",
                    note=str(exc),
                )
                return
            if reassembled is None:
                self.logger.log_packet(
                    direction="RX",
                    src=addr,
                    dst=self.bound_address,
                    packet=packet,
                    raw_len=len(raw),
                    status="VALID",
                    note=self.fragment_reassembler.last_outcome,
                )
                return
            message: MessageView = reassembled
        else:
            message = MessageView.from_packet(packet)

        self.logger.log_packet(
            direction="RX",
            src=addr,
            dst=self.bound_address,
            packet=packet,
            raw_len=len(raw),
            status="VALID",
            note=(
                self.fragment_reassembler.last_outcome
                if isinstance(message, ReassembledMessage)
                else ""
            ),
        )

        if message.msg_type == MessageType.WORKER_JOIN:
            self._handle_worker_join(message, addr)
        elif message.msg_type == MessageType.HEARTBEAT:
            self._handle_heartbeat(message, addr)
        elif message.msg_type == MessageType.TASK_RESULT:
            self._handle_task_result(message, addr)
        else:
            self.malformed_packets_dropped += 1
            self.logger.log_packet(
                direction="RX",
                src=addr,
                dst=self.bound_address,
                packet=packet,
                raw_len=len(raw),
                status="UNEXPECTED_TYPE",
                note=f"Server does not accept {message.msg_type.name}",
            )

    # ==========================================================================
    # Registration and Heartbeats
    # ==========================================================================

    def _handle_worker_join(self, packet: MessageView, addr: tuple[str, int]) -> None:
        if packet.worker_id == 0:
            self.malformed_packets_dropped += 1
            return
        try:
            join_info = WorkerJoinPayload.unpack(packet.payload)
        except ProtocolError:
            self.malformed_packets_dropped += 1
            return

        now = time.perf_counter()
        session = self.workers.get(packet.worker_id)
        if session is None:
            session = WorkerSession(
                worker_id=packet.worker_id,
                address=addr,
                capabilities=join_info.capabilities,
                max_concurrency=max(1, join_info.max_concurrency),
                registered_at=now,
                last_seen=now,
            )
            self.workers[packet.worker_id] = session
        else:
            session.address = addr
            session.last_seen = now
            session.consecutive_timeouts = 0

        ack_pkt = RJDAPPacket(
            msg_type=MessageType.WORKER_JOIN,
            flags=Flag.SYN | Flag.ACK,
            worker_id=packet.worker_id,
            task_id=0,
            attempt_num=0,
            fence_token=0,
            payload=join_info.pack(),
        )
        self._send_packet(ack_pkt, addr, note="JOIN_ACK")
        if len(self.committed_ledger) >= self.total_tasks:
            self._send_shutdown_to(packet.worker_id, addr)
            return
        self._schedule_available_tasks()

    def _handle_heartbeat(self, packet: MessageView, addr: tuple[str, int]) -> None:
        session = self.workers.get(packet.worker_id)
        if session is None:
            return
        try:
            hb = HeartbeatPayload.unpack(packet.payload)
        except ProtocolError:
            self.malformed_packets_dropped += 1
            return

        session.address = addr
        session.last_seen = time.perf_counter()
        session.consecutive_timeouts = 0

        if len(self.committed_ledger) >= self.total_tasks:
            self._send_shutdown_to(packet.worker_id, addr)
            return

        ack_hb = RJDAPPacket(
            msg_type=MessageType.HEARTBEAT,
            flags=Flag.ACK,
            worker_id=packet.worker_id,
            task_id=hb.active_task_id,
            attempt_num=packet.attempt_num,
            fence_token=packet.fence_token,
            payload=hb.pack(),
        )
        self._send_packet(ack_hb, addr, note="HEARTBEAT_ACK")
        self._schedule_available_tasks()

    # ==========================================================================
    # IRCL Commit and Lease Fencing
    # ==========================================================================

    def _handle_task_result(self, packet: MessageView, addr: tuple[str, int]) -> None:
        session = self.workers.get(packet.worker_id)
        if session is None:
            self.malformed_packets_dropped += 1
            return

        now = time.perf_counter()
        session.address = addr
        session.last_seen = now
        session.consecutive_timeouts = 0

        try:
            if isinstance(packet, ReassembledMessage):
                result_data, _blob = TaskResultPayload.unpack_prefix(packet.payload)
            else:
                result_data = TaskResultPayload.unpack(packet.payload)
        except ProtocolError:
            self.malformed_packets_dropped += 1
            return

        task = self.tasks.get(packet.task_id)
        if task is None:
            self.malformed_packets_dropped += 1
            return

        if task.task_id in self.committed_ledger:
            committed = self.committed_ledger[task.task_id]
            self.duplicate_results_dropped += 1
            ack_payload = AckResultPayload(
                status_code=1,
                committed_worker_id=committed.worker_id,
            )
            ack_pkt = RJDAPPacket(
                msg_type=MessageType.ACK_RESULT,
                flags=Flag.ACK | Flag.COMMITTED,
                worker_id=packet.worker_id,
                task_id=task.task_id,
                attempt_num=packet.attempt_num,
                fence_token=committed.fence_token,
                payload=ack_payload.pack(),
            )
            self._send_packet(ack_pkt, addr, note="DUPLICATE_SUPPRESSED_REACK")
            if len(self.committed_ledger) >= self.total_tasks:
                self._send_shutdown_to(packet.worker_id, addr)
            return

        if task.state != TaskState.IN_FLIGHT or packet.fence_token != task.fence_token:
            self.stale_results_fenced += 1
            ack_payload = AckResultPayload(
                status_code=2,
                committed_worker_id=task.assigned_worker or 0,
            )
            ack_pkt = RJDAPPacket(
                msg_type=MessageType.ACK_RESULT,
                flags=Flag.ACK | Flag.STALE_FENCE,
                worker_id=packet.worker_id,
                task_id=task.task_id,
                attempt_num=packet.attempt_num,
                fence_token=task.fence_token,
                payload=ack_payload.pack(),
            )
            self._send_packet(ack_pkt, addr, note="STALE_FENCE_REJECTED")
            return

        task.state = TaskState.COMMITTED
        task.last_timed_out_worker = None
        self._uncommitted_timeout_rounds = 0
        if task.attempt_num == 1 or self.srtt_sec is None:
            self._update_rtt(now - task.dispatched_at)

        first_disp = task.first_dispatched_at if task.first_dispatched_at is not None else task.dispatched_at
        self.committed_ledger[task.task_id] = CommittedEntry(
            task_id=task.task_id,
            worker_id=packet.worker_id,
            attempt_num=packet.attempt_num,
            fence_token=packet.fence_token,
            result=result_data,
            committed_at=now,
            first_dispatched_at=first_disp,
            last_dispatched_at=task.dispatched_at,
        )

        if session.active_task_id == task.task_id:
            session.active_task_id = None
        session.completed_count += 1

        ack_payload = AckResultPayload(
            status_code=0,
            committed_worker_id=packet.worker_id,
        )
        ack_pkt = RJDAPPacket(
            msg_type=MessageType.ACK_RESULT,
            flags=Flag.ACK | Flag.COMMITTED,
            worker_id=packet.worker_id,
            task_id=task.task_id,
            attempt_num=packet.attempt_num,
            fence_token=packet.fence_token,
            payload=ack_payload.pack(),
        )
        self._send_packet(ack_pkt, addr, note="RESULT_COMMITTED")

        if len(self.committed_ledger) == self.total_tasks and self.completed_at is None:
            self.completed_at = now

        self._schedule_available_tasks()

    # ==========================================================================
    # Scheduler and Timeout Reassignment
    # ==========================================================================

    def _schedule_available_tasks(self) -> None:
        if len(self.workers) < self.min_workers or not self.pending_queue:
            return

        now = time.perf_counter()
        if self.dispatch_started_at is None:
            self.dispatch_started_at = now

        alive_ids = {
            wid for wid, s in self.workers.items() if not self._is_worker_dead(s, now)
        }
        idle_sessions = [s for s in self.workers.values() if s.active_task_id is None]
        candidates = (
            [s for s in idle_sessions if s.worker_id in alive_ids]
            if alive_ids
            else idle_sessions
        )
        candidates.sort(
            key=lambda s: (s.consecutive_timeouts, s.last_dispatched_at, s.worker_id)
        )

        for session in candidates:
            if not self.pending_queue:
                break

            selected_task_id: Optional[int] = None
            skipped: list[int] = []
            while self.pending_queue:
                candidate_tid = self.pending_queue.popleft()
                candidate_task = self.tasks[candidate_tid]
                if candidate_task.state == TaskState.COMMITTED:
                    continue
                other_alive = any(wid != session.worker_id for wid in alive_ids)
                if candidate_task.last_timed_out_worker == session.worker_id and other_alive:
                    skipped.append(candidate_tid)
                    continue
                selected_task_id = candidate_tid
                break

            for tid in reversed(skipped):
                self.pending_queue.appendleft(tid)

            if selected_task_id is None:
                continue

            task = self.tasks[selected_task_id]
            if task.attempt_num >= 1:
                self.reassigned_task_count += 1

            now_disp = time.perf_counter()
            task.attempt_num = min(255, task.attempt_num + 1)
            task.fence_token = min(255, task.fence_token + 1)
            task.state = TaskState.IN_FLIGHT
            task.assigned_worker = session.worker_id
            task.dispatched_at = now_disp
            if task.first_dispatched_at is None:
                task.first_dispatched_at = now_disp
            session.active_task_id = task.task_id
            session.last_dispatched_at = now_disp

            dispatch_bytes = task.dispatch_payload.pack() + task.dispatch_blob
            note = f"DISPATCH_ATTEMPT_{task.attempt_num}_FENCE_{task.fence_token}"
            dispatch_packets = fragment_payload(
                msg_type=MessageType.TASK_DISPATCH,
                payload=dispatch_bytes,
                flags=Flag.RETRANSMIT if task.attempt_num > 1 else Flag.NONE,
                worker_id=session.worker_id,
                task_id=task.task_id,
                attempt_num=task.attempt_num,
                fence_token=task.fence_token,
                stats=self.fragment_stats,
            )
            for dispatch_pkt in dispatch_packets:
                if self._send_packet(dispatch_pkt, session.address, note=note):
                    if dispatch_pkt.flags & Flag.FRAG_MORE:
                        self.fragment_stats.fragments_sent += 1

    def _check_timeouts(self) -> None:
        self.fragment_reassembler.sweep()
        if len(self.workers) < self.min_workers:
            return
        now = time.perf_counter()
        timeout_threshold = self._current_timeout_sec()
        timed_out_tasks: list[int] = []
        for task_id, task in self.tasks.items():
            if task.state == TaskState.IN_FLIGHT and (now - task.dispatched_at) >= timeout_threshold:
                timed_out_tasks.append(task_id)

        for task_id in timed_out_tasks:
            task = self.tasks[task_id]
            prev_worker_id = task.assigned_worker
            task.last_timed_out_worker = prev_worker_id
            if prev_worker_id is not None and prev_worker_id in self.workers:
                prev_session = self.workers[prev_worker_id]
                prev_session.consecutive_timeouts += 1
                if prev_session.active_task_id == task_id:
                    prev_session.active_task_id = None
            task.state = TaskState.QUEUED
            task.assigned_worker = None
            self.pending_queue.append(task_id)

        if timed_out_tasks:
            if not self.committed_ledger:
                self._uncommitted_timeout_rounds += 1
            self._schedule_available_tasks()

    def broadcast_shutdown(self) -> None:
        for worker_id, session in self.workers.items():
            self._send_shutdown_to(worker_id, session.address)

    # ==========================================================================
    # Metrics and Event Loop
    # ==========================================================================

    def get_task_records(self) -> list[dict[str, Any]]:
        """Return per-task commit and latency records sorted by task_id."""
        origin = self.dispatch_started_at
        records: list[dict[str, Any]] = []
        for task_id in sorted(self.committed_ledger.keys()):
            entry = self.committed_ledger[task_id]
            first_offset_ms = (
                max(0.0, (entry.first_dispatched_at - origin) * 1000.0)
                if origin is not None
                else 0.0
            )
            commit_offset_ms = (
                max(0.0, (entry.committed_at - origin) * 1000.0)
                if origin is not None
                else 0.0
            )
            task_latency_ms = max(0.0, (entry.committed_at - entry.first_dispatched_at) * 1000.0)
            final_attempt_latency_ms = max(
                0.0, (entry.committed_at - entry.last_dispatched_at) * 1000.0
            )
            records.append(
                {
                    "run_id": self.run_id,
                    "scenario": self.scenario,
                    "task_id": entry.task_id,
                    "worker_id": entry.worker_id,
                    "attempt_num": entry.attempt_num,
                    "fence_token": entry.fence_token,
                    "was_reassigned": entry.attempt_num > 1,
                    "first_dispatch_offset_ms": round(first_offset_ms, 3),
                    "commit_offset_ms": round(commit_offset_ms, 3),
                    "task_latency_ms": round(task_latency_ms, 3),
                    "final_attempt_latency_ms": round(final_attempt_latency_ms, 3),
                    "compute_time_us": entry.result.compute_time_us,
                    "matched_count": entry.result.matched_count,
                    "best_nonce": entry.result.best_nonce,
                    "digest_head": entry.result.digest_head,
                }
            )
        return records

    def get_summary(self) -> dict[str, Any]:
        total_time_ms = 0.0
        if self.dispatch_started_at is not None and self.completed_at is not None:
            total_time_ms = round((self.completed_at - self.dispatch_started_at) * 1000.0, 3)

        committed_count = len(self.committed_ledger)
        throughput = (
            round(committed_count / (total_time_ms / 1000.0), 3) if total_time_ms > 0.0 else 0.0
        )

        latencies_ms = [
            max(0.0, (entry.committed_at - entry.first_dispatched_at) * 1000.0)
            for entry in self.committed_ledger.values()
        ]
        latency_stats = summarize_latencies(latencies_ms)

        per_worker_completed = {
            str(wid): session.completed_count for wid, session in sorted(self.workers.items())
        }
        return {
            "total_tasks": self.total_tasks,
            "committed_tasks": committed_count,
            "min_workers": self.min_workers,
            "registered_workers": len(self.workers),
            "timeout_ms": self.timeout_ms,
            "current_rto_ms": round(self._current_timeout_sec() * 1000.0, 3),
            "range_size": self.range_size,
            "seed": self.seed,
            "total_completion_time_ms": total_time_ms,
            "throughput_tasks_per_sec": throughput,
            "reassigned_task_count": self.reassigned_task_count,
            "duplicate_results_dropped": self.duplicate_results_dropped,
            "stale_results_fenced": self.stale_results_fenced,
            "malformed_packets_dropped": self.malformed_packets_dropped,
            "socket_errors_handled": self.socket_errors_handled,
            "socket_send_errors": self.socket_send_errors,
            "socket_recv_errors": self.socket_recv_errors,
            **latency_stats,
            "packets_tx": self.packets_tx,
            "packets_rx": self.packets_rx,
            "bytes_tx": self.bytes_tx,
            "bytes_rx": self.bytes_rx,
            "per_worker_completed": per_worker_completed,
            **asdict(self.fragment_stats),
        }

    def run_until_complete(self, max_runtime_sec: float = 30.0) -> dict[str, Any]:
        start_wall = time.perf_counter()
        shutdown_started_at: Optional[float] = None
        recv_error_streak = 0
        try:
            while (time.perf_counter() - start_wall) < max_runtime_sec:
                try:
                    raw, addr = self.sock.recvfrom(MAX_DATAGRAM_SIZE + 64)
                except socket.timeout:
                    recv_error_streak = 0
                except OSError:
                    recv_error_streak += 1
                    self.socket_errors_handled += 1
                    self.socket_recv_errors += 1
                    if recv_error_streak > 3:
                        time.sleep(min(0.05, 0.005 * recv_error_streak))
                else:
                    recv_error_streak = 0
                    self.handle_datagram(raw, addr)

                if len(self.committed_ledger) < self.total_tasks:
                    self._check_timeouts()
                else:
                    self.fragment_reassembler.sweep()
                    now = time.perf_counter()
                    if shutdown_started_at is None:
                        shutdown_started_at = now
                        self.broadcast_shutdown()
                        if self.shutdown_linger_sec <= 0.0:
                            break
                    elif (now - shutdown_started_at) >= self.shutdown_linger_sec:
                        self.broadcast_shutdown()
                        break
        finally:
            summary = self.get_summary()
            if self.summary_path is not None:
                self.summary_path.parent.mkdir(parents=True, exist_ok=True)
                self.summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            if self.summary_csv_path is not None:
                export_run_summary_csv(
                    self.summary_csv_path,
                    summary,
                    run_id=self.run_id,
                    scenario=self.scenario,
                    append=True,
                )
            if self.tasks_csv_path is not None:
                export_task_distribution_csv(
                    self.tasks_csv_path,
                    self.get_task_records(),
                    run_id=self.run_id,
                    scenario=self.scenario,
                    append=False,
                )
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
    parser = argparse.ArgumentParser(description="RJDAP-LF v1 UDP Command Hub Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind IP address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9999, help="Bind UDP port (default: 9999)")
    parser.add_argument("--tasks", type=int, default=1000, help="Total tasks in queue (default: 1000)")
    parser.add_argument(
        "--min-workers",
        type=int,
        default=4,
        help="Minimum registered workers before dispatching begins (default: 4)",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=200,
        help="Task lease timeout in milliseconds before reassignment (default: 200)",
    )
    parser.add_argument("--range-size", type=int, default=64, help="Hashes per task (default: 64)")
    parser.add_argument("--seed", type=int, default=2026, help="Deterministic seed (default: 2026)")
    parser.add_argument(
        "--shutdown-linger-ms",
        type=int,
        default=150,
        help="Post-completion drain window in ms to answer late retransmissions (default: 150)",
    )
    parser.add_argument(
        "--dispatch-blob-bytes",
        type=int,
        default=0,
        help="Optional extra bytes appended to TASK_DISPATCH payloads (default: 0)",
    )
    parser.add_argument(
        "--max-runtime",
        type=float,
        default=30.0,
        help="Maximum server runtime in seconds (default: 30.0)",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=Path("logs/server.log"),
        help="Packet log file path (default: logs/server.log)",
    )
    parser.add_argument(
        "--summary-file",
        type=Path,
        default=None,
        help="Optional JSON file path to write final metrics summary",
    )
    parser.add_argument(
        "--summary-csv",
        type=Path,
        default=None,
        help="Optional CSV file path to append per-run summary metrics",
    )
    parser.add_argument(
        "--tasks-csv",
        type=Path,
        default=None,
        help="Optional CSV file path to write per-task distribution metrics",
    )
    parser.add_argument(
        "--run-id",
        default="",
        help="Optional run identifier recorded in CSV exports",
    )
    parser.add_argument(
        "--scenario",
        default="baseline",
        help="Scenario label recorded in CSV exports (default: baseline)",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    server = CommandHubServer(
        host=args.host,
        port=args.port,
        total_tasks=args.tasks,
        min_workers=args.min_workers,
        timeout_ms=args.timeout_ms,
        range_size=args.range_size,
        seed=args.seed,
        log_path=args.log_file,
        summary_path=args.summary_file,
        summary_csv_path=args.summary_csv,
        tasks_csv_path=args.tasks_csv,
        run_id=args.run_id,
        scenario=args.scenario,
        shutdown_linger_ms=args.shutdown_linger_ms,
        dispatch_blob_bytes=args.dispatch_blob_bytes,
    )
    print(
        f"[SERVER] Listening on {server.bound_address[0]}:{server.bound_address[1]} "
        f"(tasks={args.tasks}, min_workers={args.min_workers}, timeout_ms={args.timeout_ms})",
        flush=True,
    )
    summary = server.run_until_complete(max_runtime_sec=args.max_runtime)
    print(f"[SERVER] Summary: {json.dumps(summary)}", flush=True)
    return 0 if summary["committed_tasks"] == args.tasks else 1


if __name__ == "__main__":
    sys.exit(main())
