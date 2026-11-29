# RJDAP-LF v1

**Course:** CSE361 Computer Networking (Fall 2026)  
**Scenario:** Distributed Fleet Defense  
**Phase 1 Demo Video:** [Watch Demo Video (MP4)](https://file.garden/aes656e9Ula7v5aX/demo%20record%20-%20compressed.mp4) (`https://file.garden/aes656e9Ula7v5aX/demo%20record%20-%20compressed.mp4`)

## Further Illustration of the Protocol ([rendered in manim](https://www.manim.community/)):


https://github.com/user-attachments/assets/f92c9d05-3bf6-4fdd-bcb1-094fe255123b

SHA-256 Demonstration (rendered in [manim](https://www.manim.community/)):

[Sha256rangescan.webm](https://github.com/user-attachments/assets/28e24ece-17fb-4f09-a94b-bd7a77cefd31)


`RJDAP-LF v1` is a UDP-based job dispatch and result aggregation protocol written in Python 3 using only the standard library. A central Command Hub distributes 1,000 stateless SHA-256 range-scan tasks to a pool of worker nodes and tracks completions in an idempotent commit ledger (`IRCL`) with monotonic `Fence_Token` values so retransmissions or late worker results are never counted twice.

## Requirements

- **OS:** Windows or Linux (tested on Windows and WSL2/Ubuntu)
- **Python:** 3.10+ (no external packages needed)

## Structure

- `src/rjdap/protocol.py`: 20-byte binary header (`!HBBHIBBHIH`), CRC-32 check, payload codecs, SHA-256 task kernel, and packet logger
- `src/rjdap/server.py`: Command Hub UDP server (worker registry, task queue, 200 ms lease timeout, fencing, commit ledger)
- `src/rjdap/worker.py`: Worker UDP client (join handshake, task execution, local result cache, 100 ms result retransmission, heartbeats)
- `scripts/run_baseline.py`: Launches 1 server + 4 workers on localhost, runs 1,000 tasks, and checks logs and summaries
- `tests/test_protocol.py`: Unit tests for framing, CRC-32 validation, duplicate suppression, and stale fence rejection
- `docs/`: Project proposal (`proposal.tex`/`.pdf`) and Mini-RFC draft (`mini_rfc_draft.tex`/`.pdf`)
- `logs/`: Packet traces and JSON run summaries

## Baseline Test (1,000 Tasks, 4 Workers)

Run the automated localhost baseline script from inside `RJDAP_Phase1`:

**Windows (PowerShell):**
```powershell
cd RJDAP_Phase1
python scripts/run_baseline.py
```

**Linux / WSL2 (Bash):**
```bash
cd RJDAP_Phase1
python3 scripts/run_baseline.py
```

The script picks a free UDP port on `127.0.0.1`, starts the server and 4 workers, runs 1,000 tasks (seed `2026`, 64 nonces per task), and verifies `1000/1000` committed tasks with `0` duplicate executions and `0` malformed packets. Packet logs (`baseline_server.log`, `baseline_worker_1..4.log`) and JSON summaries are saved in `logs/`.

## Running Manually

Run the Command Hub in one terminal and 4 workers in separate terminals (or backgrounded on Linux).

**Windows (PowerShell):**
```powershell
cd RJDAP_Phase1
$env:PYTHONPATH = "src"

python -m rjdap.server --host 127.0.0.1 --port 9999 --tasks 1000 --min-workers 4
python -m rjdap.worker --worker-id 1 --server-host 127.0.0.1 --server-port 9999
python -m rjdap.worker --worker-id 2 --server-host 127.0.0.1 --server-port 9999
python -m rjdap.worker --worker-id 3 --server-host 127.0.0.1 --server-port 9999
python -m rjdap.worker --worker-id 4 --server-host 127.0.0.1 --server-port 9999
```

**Linux / WSL2 (Bash):**
```bash
cd RJDAP_Phase1
export PYTHONPATH="src"

python3 -m rjdap.server --host 127.0.0.1 --port 9999 --tasks 1000 --min-workers 4 &
for id in 1 2 3 4; do
  python3 -m rjdap.worker --worker-id $id --server-host 127.0.0.1 --server-port 9999 &
done
wait
```

## Unit Tests

Run from inside `RJDAP_Phase1`:

```bash
# Windows
python -m unittest discover -s tests -v

# Linux
python3 -m unittest discover -s tests -v
```
