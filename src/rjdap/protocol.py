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

PROTOCOL_MAGIC: int = 0x524A  # ASCII "RJ"
PROTOCOL_VERSION: int = 1

# Network byte order (big-endian):
#   H : Magic (16 bits, offset 0)
#   B : Version [bits 7..4] | MsgType [bits 3..0] (8 bits, offset 2)
#   B : Flags (8 bits, offset 3)
#   H : Worker_ID (16 bits, offset 4)
#   I : Task_ID (32 bits, offset 6)
#   B : Attempt_Num (8 bits, offset 10)
#   B : Fence_Token (8 bits, offset 11)
#   H : Payload_Length (16 bits, offset 12)
#   I : Payload_Checksum (32 bits, offset 14)
#   H : Reserved (16 bits, offset 18)
HEADER_FORMAT: str = "!HBBHIBBHIH"
HEADER_SIZE: int = struct.calcsize(HEADER_FORMAT)  # 20 bytes
MAX_PAYLOAD_SIZE: int = 512
MAX_DATAGRAM_SIZE: int = HEADER_SIZE + MAX_PAYLOAD_SIZE  # 532 bytes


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
        if not (0 <= self.attempt_num <= 0xFF):
            raise ProtocolError(f"Attempt_Num out of 8-bit range: {self.attempt_num}")
        if not (0 <= self.fence_token <= 0xFF):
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
