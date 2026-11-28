"""Binary wire format, payload codecs, packet logging, and deterministic task kernel for RJDAP-LF v1."""

from __future__ import annotations

import hashlib
import struct
import time
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import IntEnum, IntFlag
from pathlib import Path
from typing import BinaryIO, Optional, TextIO

# ==============================================================================
# Wire Constants and Enums
# ==============================================================================

PROTOCOL_MAGIC: int = 0x524A
PROTOCOL_VERSION: int = 1

HEADER_FORMAT: str = "!HBBHIBBHIH"
HEADER_SIZE: int = struct.calcsize(HEADER_FORMAT)
MAX_PAYLOAD_SIZE: int = 512
MAX_DATAGRAM_SIZE: int = HEADER_SIZE + MAX_PAYLOAD_SIZE
MAX_ATTEMPT_NUM: int = 0xFF
MAX_FENCE_TOKEN: int = 0xFF

FRAG_SUBHEADER_FORMAT: str = "!HH"
FRAG_SUBHEADER_SIZE: int = struct.calcsize(FRAG_SUBHEADER_FORMAT)
FRAGMENT_DATA_SIZE: int = MAX_PAYLOAD_SIZE - FRAG_SUBHEADER_SIZE
MAX_FRAGMENT_COUNT: int = 64
MAX_FRAGMENTED_PAYLOAD_SIZE: int = FRAGMENT_DATA_SIZE * MAX_FRAGMENT_COUNT
MAX_REASSEMBLY_BUFFERS: int = 16
MAX_REASSEMBLY_TOMBSTONES: int = 16
FRAG_BUFFER_TTL_SEC: float = 0.2


class ProtocolError(ValueError):
    """Raised when an incoming or outgoing RJDAP-LF datagram violates protocol rules."""


class MessageType(IntEnum):
    WORKER_JOIN = 0x01
    HEARTBEAT = 0x02
    TASK_DISPATCH = 0x03
    TASK_RESULT = 0x04
    ACK_RESULT = 0x05


class Flag(IntFlag):
    NONE = 0x00
    SYN = 0x01
    ACK = 0x02
    RETRANSMIT = 0x04
    COMMITTED = 0x08
    STALE_FENCE = 0x10
    FRAG_MORE = 0x20
    SHUTDOWN = 0x40
    ERR = 0x80


# ==============================================================================
# Packet Framing and CRC-32
# ==============================================================================


def compute_crc32(data: bytes) -> int:
    """Compute unsigned 32-bit IEEE 802.3 CRC-32 checksum over payload bytes."""
    return zlib.crc32(data) & 0xFFFFFFFF


@dataclass(frozen=True)
class RJDAPPacket:
    msg_type: MessageType
    flags: Flag
    worker_id: int
    task_id: int
    attempt_num: int
    fence_token: int
    payload: bytes = b""
    version: int = PROTOCOL_VERSION
    magic: int = PROTOCOL_MAGIC
    reserved: int = 0
    payload_checksum: Optional[int] = None

    @property
    def payload_length(self) -> int:
        return len(self.payload)

    def validate_fields(self) -> None:
        if self.magic != PROTOCOL_MAGIC:
            raise ProtocolError(f"Invalid magic: 0x{self.magic:04X}")
        if self.version != PROTOCOL_VERSION:
            raise ProtocolError(f"Unsupported protocol version: {self.version}")
        if not isinstance(self.msg_type, MessageType):
            try:
                MessageType(int(self.msg_type))
            except ValueError as exc:
                raise ProtocolError(f"Invalid message type: {self.msg_type}") from exc
        if not (0 <= int(self.flags) <= 0xFF):
            raise ProtocolError(f"Flags out of 8-bit range: {self.flags}")
        if not (0 <= self.worker_id <= 0xFFFF):
            raise ProtocolError(f"Worker_ID out of 16-bit range: {self.worker_id}")
        if not (0 <= self.task_id <= 0xFFFFFFFF):
            raise ProtocolError(f"Task_ID out of 32-bit range: {self.task_id}")
        if not (0 <= self.attempt_num <= MAX_ATTEMPT_NUM):
            raise ProtocolError(f"Attempt_Num out of 8-bit range: {self.attempt_num}")
        if not (0 <= self.fence_token <= MAX_FENCE_TOKEN):
            raise ProtocolError(f"Fence_Token out of 8-bit range: {self.fence_token}")
        if len(self.payload) > MAX_PAYLOAD_SIZE:
            raise ProtocolError(
                f"Payload length {len(self.payload)} exceeds maximum {MAX_PAYLOAD_SIZE} bytes"
            )
        if self.reserved != 0:
            raise ProtocolError(f"Reserved field must be 0, got 0x{self.reserved:04X}")

    def to_bytes(self) -> bytes:
        self.validate_fields()
        ver_type = ((self.version & 0x0F) << 4) | (int(self.msg_type) & 0x0F)
        checksum = (
            compute_crc32(self.payload)
            if self.payload_checksum is None
            else (self.payload_checksum & 0xFFFFFFFF)
        )
        header = struct.pack(
            HEADER_FORMAT,
            self.magic,
            ver_type,
            int(self.flags),
            self.worker_id,
            self.task_id,
            self.attempt_num,
            self.fence_token,
            len(self.payload),
            checksum,
            self.reserved,
        )
        return header + self.payload

    @classmethod
    def from_bytes(cls, raw: bytes) -> RJDAPPacket:
        if len(raw) < HEADER_SIZE:
            raise ProtocolError(
                f"Datagram too short: {len(raw)} bytes (minimum header is {HEADER_SIZE} bytes)"
            )
        if len(raw) > MAX_DATAGRAM_SIZE:
            raise ProtocolError(
                f"Datagram too large: {len(raw)} bytes (maximum allowed is {MAX_DATAGRAM_SIZE} bytes)"
            )

        (
            magic,
            ver_type,
            flags_raw,
            worker_id,
            task_id,
            attempt_num,
            fence_token,
            payload_length,
            payload_checksum,
            reserved,
        ) = struct.unpack(HEADER_FORMAT, raw[:HEADER_SIZE])

        if magic != PROTOCOL_MAGIC:
            raise ProtocolError(f"Invalid protocol magic: 0x{magic:04X} (expected 0x{PROTOCOL_MAGIC:04X})")

        version = (ver_type >> 4) & 0x0F
        msg_type_raw = ver_type & 0x0F

        if version != PROTOCOL_VERSION:
            raise ProtocolError(f"Unsupported protocol version: {version} (expected {PROTOCOL_VERSION})")

        try:
            msg_type = MessageType(msg_type_raw)
        except ValueError as exc:
            raise ProtocolError(f"Unknown message type code: 0x{msg_type_raw:X}") from exc

        if reserved != 0:
            raise ProtocolError(f"Non-zero reserved header field: 0x{reserved:04X}")

        if payload_length > MAX_PAYLOAD_SIZE:
            raise ProtocolError(
                f"Declared payload length {payload_length} exceeds limit {MAX_PAYLOAD_SIZE}"
            )

        actual_payload = raw[HEADER_SIZE:]
        if len(actual_payload) != payload_length:
            raise ProtocolError(
                f"Payload length mismatch: header declares {payload_length} bytes, "
                f"datagram contains {len(actual_payload)} payload bytes"
            )

        calculated_crc = compute_crc32(actual_payload)
        if calculated_crc != payload_checksum:
            raise ProtocolError(
                f"Payload checksum mismatch: header=0x{payload_checksum:08X}, "
                f"calculated=0x{calculated_crc:08X}"
            )

        return cls(
            msg_type=msg_type,
            flags=Flag(flags_raw),
            worker_id=worker_id,
            task_id=task_id,
            attempt_num=attempt_num,
            fence_token=fence_token,
            payload=actual_payload,
            version=version,
            magic=magic,
            reserved=reserved,
            payload_checksum=payload_checksum,
        )


# ==============================================================================
# Fragmentation Codec
# ==============================================================================


@dataclass
class FragmentStats:
    fragments_sent: int = 0
    messages_fragmented: int = 0
    fragments_received: int = 0
    messages_reassembled: int = 0
    fragments_dropped: int = 0
    reassembly_timeouts: int = 0


@dataclass(frozen=True)
class MessageView:
    msg_type: MessageType
    flags: Flag
    worker_id: int
    task_id: int
    attempt_num: int
    fence_token: int
    payload: bytes
    version: int = PROTOCOL_VERSION
    magic: int = PROTOCOL_MAGIC

    @classmethod
    def from_packet(cls, packet: RJDAPPacket) -> "MessageView":
        return cls(
            msg_type=packet.msg_type,
            flags=packet.flags,
            worker_id=packet.worker_id,
            task_id=packet.task_id,
            attempt_num=packet.attempt_num,
            fence_token=packet.fence_token,
            payload=packet.payload,
            version=packet.version,
            magic=packet.magic,
        )


@dataclass(frozen=True)
class ReassembledMessage(MessageView):
    pass


def fragment_payload(
    *,
    msg_type: MessageType,
    payload: bytes,
    flags: Flag = Flag.NONE,
    worker_id: int = 0,
    task_id: int = 0,
    attempt_num: int = 0,
    fence_token: int = 0,
    version: int = PROTOCOL_VERSION,
    magic: int = PROTOCOL_MAGIC,
    stats: Optional[FragmentStats] = None,
) -> list[RJDAPPacket]:
    """Split a logical payload into wire packets.

    Payloads <= FRAGMENT_DATA_SIZE (508 B) return one packet and never carry FRAG_MORE.
    Larger payloads set FRAG_MORE on EVERY fragment, including the last, and prefix each
    chunk with a 4-byte !HH (index, total) sub-header.
    """
    base_flags = Flag(int(flags) & ~int(Flag.FRAG_MORE))
    if len(payload) <= FRAGMENT_DATA_SIZE:
        return [
            RJDAPPacket(
                msg_type=msg_type,
                flags=base_flags,
                worker_id=worker_id,
                task_id=task_id,
                attempt_num=attempt_num,
                fence_token=fence_token,
                payload=payload,
                version=version,
                magic=magic,
            )
        ]

    if len(payload) > MAX_FRAGMENTED_PAYLOAD_SIZE:
        raise ProtocolError(
            f"Payload too large to fragment: {len(payload)} > {MAX_FRAGMENTED_PAYLOAD_SIZE}"
        )

    total = (len(payload) + FRAGMENT_DATA_SIZE - 1) // FRAGMENT_DATA_SIZE
    packets: list[RJDAPPacket] = []
    for index in range(total):
        start = index * FRAGMENT_DATA_SIZE
        end = min(start + FRAGMENT_DATA_SIZE, len(payload))
        fragment_data = struct.pack(FRAG_SUBHEADER_FORMAT, index, total) + payload[start:end]
        packets.append(
            RJDAPPacket(
                msg_type=msg_type,
                flags=base_flags | Flag.FRAG_MORE,
                worker_id=worker_id,
                task_id=task_id,
                attempt_num=attempt_num,
                fence_token=fence_token,
                payload=fragment_data,
                version=version,
                magic=magic,
            )
        )

    if stats is not None:
        stats.messages_fragmented += 1
    return packets


# ==============================================================================
# Payload Codecs
# ==============================================================================


@dataclass(frozen=True)
class WorkerJoinPayload:
    """Payload for WORKER_JOIN (4 bytes): !BBH."""

    capabilities: int = 1
    max_concurrency: int = 1
    listen_port: int = 0

    FORMAT = "!BBH"
    SIZE = 4

    def pack(self) -> bytes:
        return struct.pack(self.FORMAT, self.capabilities, self.max_concurrency, self.listen_port)

    @classmethod
    def unpack(cls, data: bytes) -> WorkerJoinPayload:
        if len(data) != cls.SIZE:
            raise ProtocolError(f"WORKER_JOIN payload must be {cls.SIZE} bytes, got {len(data)}")
        cap, conc, port = struct.unpack(cls.FORMAT, data)
        return cls(capabilities=cap, max_concurrency=conc, listen_port=port)


@dataclass(frozen=True)
class HeartbeatPayload:
    """Payload for HEARTBEAT (12 bytes): !IIBBH."""

    timestamp_ms: int
    active_task_id: int = 0
    load_pct: int = 0
    reserved: int = 0

    FORMAT = "!IIBBH"
    SIZE = 12

    def pack(self) -> bytes:
        return struct.pack(
            self.FORMAT,
            self.timestamp_ms & 0xFFFFFFFF,
            self.active_task_id & 0xFFFFFFFF,
            self.load_pct & 0xFF,
            0,
            self.reserved & 0xFFFF,
        )

    @classmethod
    def unpack(cls, data: bytes) -> HeartbeatPayload:
        if len(data) != cls.SIZE:
            raise ProtocolError(f"HEARTBEAT payload must be {cls.SIZE} bytes, got {len(data)}")
        ts_ms, active_task, load_pct, _pad, reserved = struct.unpack(cls.FORMAT, data)
        return cls(
            timestamp_ms=ts_ms,
            active_task_id=active_task,
            load_pct=load_pct,
            reserved=reserved,
        )


@dataclass(frozen=True)
class TaskDispatchPayload:
    """Payload for TASK_DISPATCH (16 bytes): !IIII."""

    range_start: int
    range_end: int
    target_prefix: int
    seed: int

    FORMAT = "!IIII"
    SIZE = 16

    def pack(self) -> bytes:
        if self.range_end < self.range_start:
            raise ProtocolError("range_end must be >= range_start")
        return struct.pack(
            self.FORMAT,
            self.range_start & 0xFFFFFFFF,
            self.range_end & 0xFFFFFFFF,
            self.target_prefix & 0xFFFFFFFF,
            self.seed & 0xFFFFFFFF,
        )

    @classmethod
    def unpack(cls, data: bytes) -> TaskDispatchPayload:
        if len(data) != cls.SIZE:
            raise ProtocolError(f"TASK_DISPATCH payload must be {cls.SIZE} bytes, got {len(data)}")
        start, end, prefix, seed = struct.unpack(cls.FORMAT, data)
        if end < start:
            raise ProtocolError(f"Invalid TASK_DISPATCH range: [{start}, {end}]")
        return cls(range_start=start, range_end=end, target_prefix=prefix, seed=seed)

    @classmethod
    def unpack_prefix(cls, data: bytes) -> tuple["TaskDispatchPayload", bytes]:
        if len(data) < cls.SIZE:
            raise ProtocolError(f"TASK_DISPATCH payload must be at least {cls.SIZE} bytes, got {len(data)}")
        return cls.unpack(data[:cls.SIZE]), data[cls.SIZE:]


@dataclass(frozen=True)
class TaskResultPayload:
    """Payload for TASK_RESULT (16 bytes): !IIII."""

    matched_count: int
    best_nonce: int
    digest_head: int
    compute_time_us: int

    FORMAT = "!IIII"
    SIZE = 16

    def pack(self) -> bytes:
        return struct.pack(
            self.FORMAT,
            self.matched_count & 0xFFFFFFFF,
            self.best_nonce & 0xFFFFFFFF,
            self.digest_head & 0xFFFFFFFF,
            self.compute_time_us & 0xFFFFFFFF,
        )

    @classmethod
    def unpack(cls, data: bytes) -> TaskResultPayload:
        if len(data) != cls.SIZE:
            raise ProtocolError(f"TASK_RESULT payload must be {cls.SIZE} bytes, got {len(data)}")
        matched, nonce, digest, elapsed_us = struct.unpack(cls.FORMAT, data)
        return cls(
            matched_count=matched,
            best_nonce=nonce,
            digest_head=digest,
            compute_time_us=elapsed_us,
        )

    @classmethod
    def unpack_prefix(cls, data: bytes) -> tuple["TaskResultPayload", bytes]:
        if len(data) < cls.SIZE:
            raise ProtocolError(f"TASK_RESULT payload must be at least {cls.SIZE} bytes, got {len(data)}")
        return cls.unpack(data[:cls.SIZE]), data[cls.SIZE:]


@dataclass(frozen=True)
class AckResultPayload:
    """Payload for ACK_RESULT (4 bytes): !BBH."""

    status_code: int
    committed_worker_id: int
    reserved: int = 0

    FORMAT = "!BBH"
    SIZE = 4

    def pack(self) -> bytes:
        return struct.pack(
            self.FORMAT,
            self.status_code & 0xFF,
            self.reserved & 0xFF,
            self.committed_worker_id & 0xFFFF,
        )

    @classmethod
    def unpack(cls, data: bytes) -> AckResultPayload:
        if len(data) != cls.SIZE:
            raise ProtocolError(f"ACK_RESULT payload must be {cls.SIZE} bytes, got {len(data)}")
        status, res, worker_id = struct.unpack(cls.FORMAT, data)
        return cls(status_code=status, committed_worker_id=worker_id, reserved=res)


# ==============================================================================
# Fragment Reassembly
# ==============================================================================


@dataclass
class _FragmentBuffer:
    total: int
    fragments: dict[int, bytes]
    created_ns: int
    msg_type: MessageType
    worker_id: int
    task_id: int
    attempt_num: int
    fence_token: int
    version: int
    magic: int
    flags: Flag


class FragmentReassembler:
    def __init__(
        self,
        ttl_sec: float = FRAG_BUFFER_TTL_SEC,
        stats: Optional[FragmentStats] = None,
    ) -> None:
        self._buffers: dict[tuple[MessageType, int, int, int, int], _FragmentBuffer] = {}
        self._completed: dict[tuple[MessageType, int, int, int, int], int] = {}
        self._ttl_ns = int(ttl_sec * 1_000_000_000)
        self.stats = stats if stats is not None else FragmentStats()
        self.last_outcome: str = ""

    def add(
        self,
        packet: RJDAPPacket,
        now_ns: Optional[int] = None,
    ) -> Optional[ReassembledMessage]:
        now = time.monotonic_ns() if now_ns is None else now_ns

        if not (packet.flags & Flag.FRAG_MORE):
            self.stats.fragments_dropped += 1
            raise ProtocolError("Fragment packet is missing FRAG_MORE")

        if len(packet.payload) < FRAG_SUBHEADER_SIZE:
            self.stats.fragments_dropped += 1
            raise ProtocolError("Fragment payload is shorter than the sub-header")

        index, total = struct.unpack(
            FRAG_SUBHEADER_FORMAT, packet.payload[:FRAG_SUBHEADER_SIZE]
        )
        if total < 1 or total > MAX_FRAGMENT_COUNT or index >= total:
            self.stats.fragments_dropped += 1
            raise ProtocolError(f"Invalid fragment index/total: {index}/{total}")

        key = (
            packet.msg_type,
            packet.worker_id,
            packet.task_id,
            packet.attempt_num,
            packet.fence_token,
        )

        completed_expiry = self._completed.get(key)
        if completed_expiry is not None:
            if now < completed_expiry:
                self.stats.fragments_dropped += 1
                self.last_outcome = "FRAG_TOMBSTONED"
                return None
            del self._completed[key]

        if len(self._buffers) >= MAX_REASSEMBLY_BUFFERS:
            self.sweep(now_ns=now)

        base_flags = Flag(int(packet.flags) & ~int(Flag.FRAG_MORE))
        buffer = self._buffers.get(key)
        if buffer is None:
            if len(self._buffers) >= MAX_REASSEMBLY_BUFFERS:
                self.stats.fragments_dropped += 1
                raise ProtocolError("Too many concurrent reassembly buffers")
            buffer = _FragmentBuffer(
                total=total,
                fragments={},
                created_ns=now,
                msg_type=packet.msg_type,
                worker_id=packet.worker_id,
                task_id=packet.task_id,
                attempt_num=packet.attempt_num,
                fence_token=packet.fence_token,
                version=packet.version,
                magic=packet.magic,
                flags=base_flags,
            )
            self._buffers[key] = buffer
        elif buffer.total != total:
            self.stats.fragments_dropped += 1
            raise ProtocolError(
                f"Inconsistent fragment total for existing buffer: {buffer.total} != {total}"
            )

        chunk = packet.payload[FRAG_SUBHEADER_SIZE:]
        if index in buffer.fragments:
            self.stats.fragments_dropped += 1
            if buffer.fragments[index] != chunk:
                raise ProtocolError(f"Conflicting duplicate fragment index: {index}")
            self.last_outcome = "FRAG_DUP"
            return None

        buffer.fragments[index] = chunk
        buffer.flags |= base_flags
        self.stats.fragments_received += 1

        if len(buffer.fragments) != buffer.total:
            self.last_outcome = "FRAG_PARTIAL"
            return None

        payload = b"".join(buffer.fragments[i] for i in range(buffer.total))
        del self._buffers[key]
        if len(self._completed) >= MAX_REASSEMBLY_TOMBSTONES:
            oldest_key = min(self._completed, key=self._completed.get)
            del self._completed[oldest_key]
        self._completed[key] = now + self._ttl_ns
        self.stats.messages_reassembled += 1
        self.last_outcome = "FRAG_COMPLETE"
        return ReassembledMessage(
            msg_type=buffer.msg_type,
            flags=buffer.flags,
            worker_id=buffer.worker_id,
            task_id=buffer.task_id,
            attempt_num=buffer.attempt_num,
            fence_token=buffer.fence_token,
            payload=payload,
            version=buffer.version,
            magic=buffer.magic,
        )

    def sweep(self, now_ns: Optional[int] = None) -> int:
        now = time.monotonic_ns() if now_ns is None else now_ns

        expired_buffers = [
            key
            for key, buffer in self._buffers.items()
            if now - buffer.created_ns >= self._ttl_ns
        ]
        for key in expired_buffers:
            del self._buffers[key]

        expired_completions = [
            key for key, expiry in self._completed.items() if now >= expiry
        ]
        for key in expired_completions:
            del self._completed[key]

        self.stats.reassembly_timeouts += len(expired_buffers)
        return len(expired_buffers)


# ==============================================================================
# Task Computation and Packet Logger
# ==============================================================================


def execute_task_computation(task_id: int, dispatch: TaskDispatchPayload) -> TaskResultPayload:
    """Execute deterministic threat-signature scan over [range_start, range_end).

    For each nonce in [range_start, range_end), computes SHA-256 over the 12-byte
    big-endian tuple (seed, task_id, nonce). Tracks the lowest 32-bit digest head
    observed and counts how many digests have their top byte equal to target_prefix.
    """
    t0 = time.perf_counter_ns()
    matched_count = 0
    best_nonce = dispatch.range_start
    best_digest_head = 0xFFFFFFFF
    target_byte = dispatch.target_prefix & 0xFF

    prefix_bytes = struct.pack("!II", dispatch.seed & 0xFFFFFFFF, task_id & 0xFFFFFFFF)
    for nonce in range(dispatch.range_start, dispatch.range_end):
        digest = hashlib.sha256(prefix_bytes + struct.pack("!I", nonce & 0xFFFFFFFF)).digest()
        head32 = struct.unpack("!I", digest[:4])[0]
        if digest[0] == target_byte:
            matched_count += 1
        if head32 < best_digest_head:
            best_digest_head = head32
            best_nonce = nonce

    elapsed_us = max(1, (time.perf_counter_ns() - t0) // 1_000)
    return TaskResultPayload(
        matched_count=matched_count,
        best_nonce=best_nonce,
        digest_head=best_digest_head,
        compute_time_us=min(elapsed_us, 0xFFFFFFFF),
    )


class PacketLogger:
    """Structured packet logger recording timestamps, addresses, header fields, and validation status."""

    def __init__(self, role: str, log_path: Optional[Path] = None) -> None:
        self.role = role
        self._file: Optional[TextIO] = None
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(log_path, "w", encoding="utf-8", buffering=1)

    def log_packet(
        self,
        direction: str,
        src: tuple[str, int],
        dst: tuple[str, int],
        packet: Optional[RJDAPPacket],
        raw_len: int,
        status: str = "OK",
        note: str = "",
    ) -> None:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        if packet is not None:
            crc = (
                packet.payload_checksum
                if packet.payload_checksum is not None
                else compute_crc32(packet.payload)
            )
            line = (
                f"{ts} | role={self.role} | dir={direction} | "
                f"src={src[0]}:{src[1]} | dst={dst[0]}:{dst[1]} | "
                f"type={packet.msg_type.name} | flags=0x{int(packet.flags):02X} | "
                f"worker_id={packet.worker_id} | task_id={packet.task_id} | "
                f"attempt={packet.attempt_num} | fence={packet.fence_token} | "
                f"pkt_len={raw_len} | payload_len={packet.payload_length} | "
                f"crc32=0x{crc:08X} | status={status}"
            )
        else:
            line = (
                f"{ts} | role={self.role} | dir={direction} | "
                f"src={src[0]}:{src[1]} | dst={dst[0]}:{dst[1]} | "
                f"type=MALFORMED | pkt_len={raw_len} | status={status}"
            )
        if note:
            line += f" | note={note}"
        if self._file is not None:
            self._file.write(line + "\n")

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None
