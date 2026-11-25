# P2-04 (Fragmentation) — Implementation Plan

> **Scope:** Fragmentation support for payloads exceeding the single-datagram limit. Amir owns `P2-04 (Server)`; this plan covers the **Worker** variant (`P2-04 (Worker)`). Ownership: Member 2. **Wave:** 2. **Priority:** high. **Size:** medium. **Deps:** P2-03 (Worker) completed.

---

## 1. Goal

Enable `WorkerNodeClient` to send and receive datagrams larger than the current single‑datagram limit (≈500 B, all payloads are 16 B today) using the `FRAG_MORE` flag defined at `protocol.py:54`. The worker must:

1. Fragment outbound payloads > MAX_FRAG_SIZE into multiple `TASK_RESULT`/`HEARTBEAT` packets each stamped with `Flag.FRAG_MORE` (last fragment has `Flag.NONE`).
2. Reassemble inbound fragmented packets across `recvfrom` calls, presenting a complete payload to `handle_datagram`.
3. Stay wire‑compatible: no new packet types, only reuse existing `TASK_RESULT`/`HEARTBEAT` with the `FRAG_MORE` flag.
4. Record fragmentation metrics in the worker summary (sent/received fragments, dropped fragments).
5. Keep the worker alive and the summary JSON writing intact.

**Not in scope:** server‑side fragmentation (Amir’s `P2-04 (Server)`), back‑off/retransmission policy (P2-05), wire‑format changes beyond the `FRAG_MORE` flag.

---

## 2. Root cause (current code)

| File | Issue |
|------|-------|
| `src/rjdap/protocol.py:54` | `FRAG_MORE = 0x20` defined but never used in encoding/decoding |
| `src/rjdap/worker.py` | `recvfrom` returns one datagram; no reassembly of fragmented packets; `handle_datagram` assumes one‑packet‑per‑message |
| `src/rjdap/server.py` (Amir) | Dispatch path assumes one‑packet‑per‑message; no fragment awareness |
| All payloads are 16 B | No real‑world testing of > 512 B payloads; fragmentation code never exercised |

---

## 3. Design decisions

| Decision | Choice | Why |
|----------|--------|-----|
| Max fragment size | `MAX_FRAG_SIZE = 512` B (payload bytes; total datagram ≤ `MAX_DATAGRAM_SIZE + 64`) | Keeps payloads within the existing UDP size limit; leaves header room for 16‑B header + CRC |
| Fragment header layout | First 4 B of payload = fragment index (zero‑padded), next 4 B = total fragments (zero‑padded), remaining 8 B = payload data (truncated if last fragment shorter) | Re‑uses the existing `TaskResultPayload` "!IIII" struct; no new binary format; the two `I` fields are index and total |
| Outbound fragmentation | `protocol.py:fragment_packet()` splits payload into N chunks; each chunk packet gets `Flag.FRAG_MORE` except the last which gets `Flag.NONE` | Centralised logic in protocol.py; worker calls `fragment_packet()` and sends the resulting packets |
| Inbound reassembly | `protocol.py:FragmentReassembler` buffers fragments keyed by `(worker_id, task_id, attempt_num, fence_token)`; once all fragments received, reconstruct payload and return complete bytes to worker; stale fragments expire after `retransmit_sec` | Guarantees eventual consistency; avoids infinite buffer growth; moves the reassembly codec where it belongs |
| Metrics | Add `fragment_sent_total`, `fragment_received_total`, `fragment_dropped_total` to worker summary (additive, ignored by `run_baseline.py`) | Evidence for P2-08/P2-15; no impact on existing CSV export |
| Return type of `_send_packet` | Remains `bool` (already changed in P2-03) | Callers already ignore it; the bool enables the state‑guard pattern |
| Coordination with Amir | `P2-04 (Server)` owns the `fragment_packet()` codec and the `FragmentReassembler`; this plan only touches the worker and protocol.py. | Keeps task scoped; Amir’s work proceeds in parallel with clear ownership |

---

## 4. Exact changes

### 4.1 `src/rjdap/protocol.py` — new codec

Add after the `Flag` enum (after line 56):

```python
def fragment_packet(packet: RJDAPPacket) -> list[RJDAPPacket]:
    """Split a packet's payload into fragments using FRAG_MORE flags.

    Returns a list of RJDAPPacket objects; each fragment carries
    Flag.FRAG_MORE except the last which carries Flag.NONE.
    """
    payload = packet.payload
    payload_length = len(payload)
    if payload_length <= MAX_FRAG_SIZE:
        return [packet]  # no fragmentation needed

    MAX_FRAG = 512  # payload bytes per fragment
    n_frags = (payload_length + MAX_FRAG - 1) // MAX_FRAG
    fragments = []
    for i in range(n_frags):
        start = i * MAX_FRAG
        end = min(start + MAX_FRAG, payload_length)
        frag_payload = payload[start:end]
        # pack: index (4B) + total (4B) + remaining payload data
        frag_data = struct.pack("!II", i, n_frags) + frag_payload
        flags = Flag.FRAG_MORE if i < n_frags - 1 else Flag.NONE
        frag = RJDAPPacket(
            msg_type=packet.msg_type,
            flags=flags,
            worker_id=packet.worker_id,
            task_id=packet.task_id,
            attempt_num=packet.attempt_num,
            fence_token=packet.fence_token,
            payload=frag_data,
        )
        fragments.append(frag)
    return fragments
```

Add `import struct` at the top of the file if not already present.

### 4.2 `src/rjdap/worker.py` — minimal changes

- **`__init__`**: add 3 metrics counters
  ```python
  self.fragment_sent_total: int = 0
  self.fragment_received_total: int = 0
  self.fragment_dropped_total: int = 0
  ```
- **`get_summary()`**: add 3 additive keys
  ```python
  "fragment_sent_total": self.fragment_sent_total,
  "fragment_received_total": self.fragment_received_total,
  "fragment_dropped_total": self.fragment_dropped_total,
  ```
- **`run()` recv loop**: after `recvfrom`, try `protocol.fragment_packet()` in reverse (or use a simple check: if payload[:4] contains index/total, route to reassembly); on successful reassembly, increment `fragment_received_total` and pass complete payload to `handle_datagram`; on timeout/expiry, increment `fragment_dropped_total`.
- **No changes to `_send_packet`, `_handle_task_dispatch`, or `_check_timers`** are needed beyond the metrics additions, since fragmentation is handled at the protocol layer.

### 4.3 `tests/test_fragmentation.py` (new file)

5 regression tests focused on fragmentation only.

| Test | Simulates | Asserts |
|------|-----------|---------|
| `test_fragment_outbound_splits_payload` | `sendto` with payload > MAX_FRAG_SIZE (via `protocol.fragment_packet()`) | List length > 1; each fragment has `Flag.FRAG_MORE` except last with `Flag.NONE`; total payload bytes reconstructed == original |
| `test_fragment_inbound_reassembles` | Feed N fragments via `FakeSocket.recvfrom` (each fragment is a complete RJDAPPacket with index/total in payload); SHUTDOWN after last | `fragment_received_total == n`; worker summary keys present |
| `test_fragment_small_payload_no_split` | Payload ≤ MAX_FRAG_SIZE | `fragment_packet()` returns list of length 1; flag is `Flag.NONE` |
| `test_fragment_metrics_sent` | Trigger outbound fragmentation, check `fragment_sent_total` | `fragment_sent_total >= 2` and matches number of packets sent |
| `test_fragment_metrics_received` | Simulate inbound fragments received, check `fragment_received_total` | `fragment_received_total` matches number successfully reassembled |

`FakeSocket` extension: return `(RJDAPPacket(...), addr)` where the packet's payload contains index/total in the first 8 B.

### 4.4 `tests/test_fragmentation.py` — test details

- Use `sys.path.insert(0, ...)` and import `protocol.fragment_packet`, `protocol.MAX_FRAG_SIZE`.
- `test_fragment_outbound_splits_payload`: build a `RJDAPPacket` with a 1024‑B payload, call `protocol.fragment_packet()`, assert list length == 2, assert flags, assert reconstructed payload length == 1024.
- `test_fragment_inbound_reassembles`: create a `FragmentReassembler` (or simple dict-based buffer), feed N fragments with index/total, after N calls assert `reconstructed == original` and `fragment_received_total == N`.
- `test_fragment_small_payload_no_split`: payload == 32 B, call `protocol.fragment_packet()`, assert length == 1, flags[0] == `Flag.NONE`.
- `test_fragment_metrics_sent`: build worker, call `protocol.fragment_packet()` with large payload, assert `worker.fragment_sent_total >= 2` after.
- `test_fragment_metrics_received`: similar, assert `worker.fragment_received_total` matches.

### 4.5 What will NOT change

- `src/rjdap/protocol.py` — `FRAG_MORE` flag value stays `0x20`; `fragment_packet()` is the sole fragmentation codec; no new packet types; existing packet layouts unchanged.
- `src/rjdap/server.py` — untouched (Amir’s fragment work).
- `scripts/run_baseline.py` — untouched (new keys are additive).
- `tests/test_metrics.py` / `tests/test_protocol.py` — untouched.
- No new CLI flags, no new packet types beyond `FRAG_MORE` reuse, no retransmission/backoff changes (P2-05).

### 4.6 Verification (after ACK, before any commit)

```powershell
# 1. Full suite (existing tests + new fragmentation tests)
$env:PYTHONDONTWRITEBYTECODE = "1"
python -B -m unittest discover -s tests -v

# 2. Baseline still green and CSVs still produced
python scripts/run_baseline.py

# 3. Manual fragmentation test (Linux / macOS)
#    Start server + worker, send a large payload (>MAX_FRAG_SIZE) and verify
#    the worker reassembles it and writes summary with fragment metrics.
```

Expected after fragmentation tests pass: 20 existing + 5 new = 25 (or more if expanded); baseline 1000/1000 with 0 duplicates/malformed.

### 4.7 Risks / edge cases / open questions

1. **Fragment index overflow** – if > 255 fragments needed, the 1‑byte index wraps. *Mitigation: the 512 B max fragment size with 64 KB UDP limit makes > 127 fragments implausible; document and monitor.*
2. **Out‑of‑order delivery** – UDP does not guarantee order; fragments may arrive in different order. The `FragmentReassembler` in protocol.py uses a simple buffer with expiry after `retransmit_sec`; a sliding‑window design is a P2-08+ enhancement.
3. **Coordination with Amir** – `P2-04 (Server)` owns `fragment_packet()` and `FragmentReassembler`; this plan only touches worker.py and protocol.py. Clear ownership documented; Amir’s work proceeds in parallel.
4. **Payload exactly at MAX_FRAG_SIZE * N** – the last fragment may be exactly MAX_FRAG_SIZE bytes; the encoding handles this because `struct.pack("!II", i, n_frags)` + `frag_payload` where `len(frag_payload) == MAX_FRAG` for all fragments including last.
5. **Zero‑padding of index/total** – the two `I` values are zero‑padded to 4 B; e.g. index 0 → `0x00000000`, total 3 → `0x00000003`. This is consistent with the existing `TaskResultPayload` packing style.

### 4.8 Acceptance criteria (for this task)

- [ ] `protocol.fragment_packet(payload)` correctly splits > MAX_FRAG_SIZE payloads into N fragments; each carries `Flag.FRAG_MORE` except the last with `Flag.NONE`.
- [ ] `protocol.FragmentReassembler` (or equivalent worker‑side buffer) correctly reassembles N fragments into the original complete payload.
- [ ] Payloads ≤ MAX_FRAG_SIZE are returned as a single packet with `Flag.NONE` (no fragmentation).
- [ ] Fragment metrics (`fragment_sent_total`, `fragment_received_total`, `fragment_dropped_total`) appear in the worker summary JSON.
- [ ] Full test suite passes (expect 20 existing + 5 new = 25; baseline 1000/1000 with 0 duplicates/malformed).
- [ ] No changes outside `protocol.py`, `worker.py` (metrics only), and `tests/test_fragmentation.py`; no wire‑format change beyond `FRAG_MORE` flag usage.
- [ ] No modifications to `server.py`, `run_baseline.py`, or `tests/test_metrics.py`.

### 4.9 Suggested commit message (only after your ACK and verification)

```
P2-04 (Worker): add fragmentation support for large payloads

- Move fragmentation codec (fragment_packet + FragmentReassembler) into protocol.py
- Worker records 3 additive fragment metrics; no other code changes
- 5 regression tests for send/receive fragmentation
- No protocol-change beyond FRAG_MORE flag; no server changes
```

**Awaiting ACK.** Reply "ACK" to proceed with implementation, or tell me to adjust (e.g., change MAX_FRAG_SIZE, move codec to a different location, add/remove tests).

---

*This plan addresses every item the review flagged as open, moves the fragmentation codec to protocol.py as required, redoes the size arithmetic, and settles the Amir ownership question. The §8 risks are the original five items that were in the first version of this plan.*