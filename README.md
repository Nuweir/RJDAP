# RJDAP-LF v1

**Course:** CSE361 Computer Networking (Fall 2026)  
**Scenario:** Project 2 — Distributed Fleet Defense (RJDAP)  
**Phase 1 Demo Video:** [Watch Demo Video (MP4)](https://file.garden/aes656e9Ula7v5aX/demo%20record%20-%20compressed.mp4) (`https://file.garden/aes656e9Ula7v5aX/demo%20record%20-%20compressed.mp4`)

**Phase 3 Demo Video:** [Watch Demo Video (MP4)](https://drive.google.com/file/d/13CPPhviHxA4JaJxUwfs2jNaUQ8SUxPK9/view?usp=drive_link) (`https://drive.google.com/file/d/13CPPhviHxA4JaJxUwfs2jNaUQ8SUxPK9/view?usp=drive_link`)

## Protocol Visualizations

Protocol walkthrough (rendered in [Manim](https://www.manim.community/)):

https://github.com/user-attachments/assets/f92c9d05-3bf6-4fdd-bcb1-094fe255123b

SHA-256 range-scan kernel (rendered in [Manim](https://www.manim.community/)):

[Sha256rangescan.webm](https://github.com/user-attachments/assets/28e24ece-17fb-4f09-a94b-bd7a77cefd31)

## Overview

`RJDAP-LF v1` (Reliable Job Dispatch & Aggregation Protocol with Lease-Fenced Commit) distributes 1,000 deterministic SHA-256 range-scan tasks over UDP from a central Command Hub to 4 or more worker processes. It uses only the Python standard library (`socket`, `struct`, `zlib`, `hashlib`).

Key mechanisms:
- 20-byte big-endian header (`!HBBHIBBHIH`), 512-byte max payload, IEEE 802.3 CRC-32 validation, and `FRAG_MORE` (`0x20`) multi-datagram fragmentation/reassembly (`!HH` sub-header, 200 ms buffer TTL, tombstone cache).
- Monotonic `Fence_Token` leases (saturated at 255), an Idempotent Result Commit Ledger (`IRCL`), and status-coded `ACK_RESULT` (`0` = committed, `1` = duplicate re-ACK, `2` = stale fence).
- Jacobson/Karels adaptive lease timeout floored at 200 ms (capped at 2,000 ms), `ALIVE`/`DEAD` worker eviction (`--worker-dead-ms`, default 1,500 ms), oldest-first priority re-queueing, and a bounded post-completion drain window (`--shutdown-linger-ms`, default 150 ms).
- Bounded worker result retransmission (`100 ms` to `1,000 ms`, up to 8 retries), fence-aware ACK eviction, live `HEARTBEAT` telemetry, and `OSError`/`WinError 10054` handling on Windows and Linux.

## Tested Environments

| Context | Configuration |
|---|---|
| Committed campaign (`results/`, 30 runs at `fc2abcb`) | WSL2 kernel `6.18.58.1-microsoft-standard-WSL2` (`netem loss ... seed` supported) |
| Linux verification (`docs/verification_20261219_205536.txt`) | WSL2 Ubuntu 26.04 LTS, kernel `6.18.33.2-microsoft-standard-WSL2`, Python `3.14.4`, `iproute2-6.19.0`, `tcpdump 4.99.6`, `TShark 4.6.4` (30/30 checks passed) |
| Earlier native Linux check | Ubuntu 22.04.5 LTS, kernel `6.8.0-149-generic`, Python `3.10.12`, `iproute2-5.15.0`, `tcpdump 4.99.1`, `TShark 3.6.2` |
| Windows | Unit and UDP proxy fault-injection tests (74/74 passing) |

Core protocol code, `scripts/audit_pcap.py`, `scripts/analysis/verify_logs.py`, and `scripts/analysis/aggregate.py` use only the standard library. Only `scripts/analysis/plot_results.py` needs `matplotlib`.

## Repository Layout

- `src/rjdap/protocol.py`: 20-byte header codec, CRC-32 check, payload codecs, `FRAG_MORE` fragmenter/reassembler, SHA-256 kernel, and packet logger.
- `src/rjdap/server.py`: Command Hub UDP server (worker registry, adaptive RTO, dead-worker eviction, priority re-queueing, IRCL, drain window).
- `src/rjdap/worker.py`: Worker UDP client (join handshake, compute cache, bounded backoff, heartbeats, `SIGTERM` handler).
- `src/rjdap/metrics.py`: Latency percentiles and `run_summary.csv` / `tasks.csv` exporters.
- `scripts/run_baseline.py`: Localhost baseline runner (1 server + 4 workers, 1,000 tasks).
- `scripts/audit_pcap.py`: Libpcap forensic verifier using `rjdap.protocol` to check headers, reserved bytes, lengths, CRC-32, reassignments, and ACK status codes against `server.log` and `server_summary.json` (writes `results/forensic_audit_report.md` by default; supports `--results-dir`, `--all-dirs`, `--output`).
- `scripts/verify_linux.sh`: One-command Linux check running unit tests, localhost baseline, and all 4 `tc netem` scenarios.
- `scripts/netem/`: Linux `ip netns` + `veth` topology and experiment scripts (`topology.sh`, `run_experiment.sh`, `run_all.sh`, `run_loss_sweep.sh`, `abort.sh`).
- `scripts/analysis/`: `verify_logs.py`, `aggregate.py`, and `plot_results.py`.
- `tests/`: 74 unit and loopback fault-injection tests.
- `docs/`: `proposal.pdf`, `mini_rfc_draft.tex`/`.pdf` (Sections 1–7), `forensic_audit_report.tex`/`.pdf` (30-run pcap audit), `screenshots/` (Wireshark captures), `environment.txt`, `resources.txt`, and `verification_20261219_205536.txt`.
- `logs/`: Phase 1 localhost baseline logs and summaries.
- `results/`: 30 committed Linux `tc netem` runs (`baseline`, `crash`, `loss`, `delay`, `loss2`, `loss5` × 5 seeds), `results/summary/` CSVs, and `results/plots/` PNGs.

## Running Tests and Local Baseline

```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
python scripts/run_baseline.py
```

```bash
# Linux / WSL2
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 scripts/run_baseline.py
```

To run manually (1 server + 4 workers on `127.0.0.1:9999`):

```bash
export PYTHONPATH="src"
python3 -m rjdap.server --host 127.0.0.1 --port 9999 --tasks 1000 --min-workers 4 &
for id in 1 2 3 4; do
  python3 -m rjdap.worker --worker-id $id --server-host 127.0.0.1 --server-port 9999 &
done
wait
```

## Linux `tc netem` Experiments

The harness places the server inside network namespace `rjdap_hub` (`veth_hub`, `10.200.0.1/24`) and runs workers on the host (`veth_host`, `10.200.0.2/24`). Impairments sit on `veth_hub` egress so only server-to-worker packets are affected.

```bash
# Setup and teardown
bash scripts/netem/topology.sh up
bash scripts/netem/topology.sh down

# Manual netem commands (run_experiment.sh applies and removes these automatically)
sudo ip netns exec rjdap_hub tc qdisc add dev veth_hub root netem loss 10% seed 2026
sudo ip netns exec rjdap_hub tc qdisc add dev veth_hub root netem loss 5% seed 2026
sudo ip netns exec rjdap_hub tc qdisc add dev veth_hub root netem loss 2% seed 2026
sudo ip netns exec rjdap_hub tc qdisc add dev veth_hub root netem delay 150ms
sudo ip netns exec rjdap_hub tc qdisc del dev veth_hub root

# Automated campaigns (5 seeds: 2026..2030)
bash scripts/netem/run_all.sh 5          # baseline, crash, loss, delay (20 runs)
bash scripts/netem/run_loss_sweep.sh 5   # loss2, loss5 (10 extra runs)

# Single run / abort / full Linux verification
bash scripts/netem/run_experiment.sh <baseline|crash|loss|delay|loss2|loss5> 2026
bash scripts/netem/abort.sh
bash scripts/verify_linux.sh
```

Note for Windows checkouts: if Git checked out `.sh` files with CRLF line endings, convert them to LF before running under WSL (for example, `find scripts -name '*.sh' -exec sed -i 's/\r$//' {} +` or `git config core.autocrlf input`).

## Committed Results and Verification

`results/` already holds 30 completed runs (`20261206_182700` to `20261206_183427`), including `capture.pcap` for every run (5 per scenario). Summary outputs are in `results/summary/` (`all_runs.csv`, `scenario_stats.csv`, `verification_report.csv`) and plots in `results/plots/` (`fig1`–`fig7`).

```bash
python3 scripts/analysis/verify_logs.py    # 625/625 checks passing
python3 scripts/audit_pcap.py              # 105,132 packets across 30 pcaps, 0 errors (--results-dir, --output)
python3 scripts/analysis/aggregate.py      # min/median/max CSVs
python3 scripts/analysis/plot_results.py   # requires matplotlib
```

Inspect specific recovery frames directly with `tshark`:

```bash
# Loss scenario (task_id=42: reassigned attempt=2, cached retx, status=1 re-ACK)
tshark -r results/loss_seed2026_20261206_182735/capture.pcap \
  -Y "frame.number==266 || frame.number==272 || frame.number==376 || frame.number==377" \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e udp.srcport -e ip.dst -e udp.dstport -e udp.length -e data.data

# Crash scenario (task_id=245: SIGKILL Worker 1, reassigned to Worker 3)
tshark -r results/crash_seed2026_20261206_182717/capture.pcap \
  -Y "frame.number==738 || frame.number==3007 || frame.number==3008 || frame.number==3009" \
  -T fields -e frame.number -e frame.time_relative -e ip.src -e udp.srcport -e ip.dst -e udp.dstport -e udp.length -e data.data
```

See `docs/mini_rfc_draft.pdf` (Sections 6–7) and `docs/forensic_audit_report.pdf` for the min/median/max tables, variance notes, and full 30-run reconciliation.
