#!/usr/bin/env bash
# P2-14: one-command verification of the codebase on Linux.
#   bash scripts/verify_linux.sh                 full: unit tests + baseline + 4 netem scenarios
#   SKIP_NETEM=1 bash scripts/verify_linux.sh    code checks only (no sudo / netem)
# Writes docs/verification_<timestamp>.txt (commit it as evidence).
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
SEED=${SEED:-2026}
STAMP=$(date +%Y%m%d_%H%M%S)
mkdir -p docs
REPORT="$ROOT/docs/verification_${STAMP}.txt"
PASS=0
FAIL=0

say()   { echo "$*" | tee -a "$REPORT"; }
ok()    { PASS=$((PASS + 1)); say "[PASS] $*"; }
bad()   { FAIL=$((FAIL + 1)); say "[FAIL] $*"; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
jget()  { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2" 2>/dev/null; }
jsum()  { python3 -c 'import json,sys; print(sum(json.load(open(sys.argv[1]))[sys.argv[2]].values()))' "$1" "$2" 2>/dev/null; }

say "RJDAP-LF Linux verification  ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
say "--- environment ---"
say "OS:      $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")"
say "Kernel:  $(uname -r)"
say "Python:  $(python3 --version 2>&1)"
say "tc:      $(tc -V 2>&1 | head -1)"
say "tcpdump: $(tcpdump --version 2>&1 | head -1)"
say "tshark:  $(tshark --version 2>&1 | head -1)"
say "git:     commit $(git rev-parse --short HEAD 2>/dev/null) on $(git rev-parse --abbrev-ref HEAD 2>/dev/null)"
DIRTY=$(git status --porcelain 2>/dev/null | grep -v 'docs/verification_' | wc -l)
if [ "$DIRTY" -eq 0 ]; then say "tree:    clean (code is exactly the committed version)"
else say "[WARN] working tree has $DIRTY uncommitted change(s): for the final run, use a fresh clone"; fi

say "--- code checks ---"
check "Python >= 3.10" python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'
UT=$(python3 -m unittest discover -s tests 2>&1); UT_RC=$?
say "$(echo "$UT" | tail -3 | sed 's/^/        /')"
if [ "$UT_RC" -eq 0 ]; then ok "unit tests pass"; else bad "unit tests"; fi
check "Phase 1 localhost baseline script passes" python3 scripts/run_baseline.py

run_scenario() {
  local sc=$1 out rc S committed sum re du
  say "--- scenario: $sc (seed $SEED) ---"
  bash scripts/netem/run_experiment.sh "$sc" "$SEED" > "/tmp/verify_${sc}.out" 2>&1; rc=$?
  if [ "$rc" -eq 0 ]; then ok "$sc: runner exit code 0"; else bad "$sc: runner exit code $rc (see /tmp/verify_${sc}.out)"; fi
    if [ "$rc" -ne 0 ]; then
    say "        --- last lines of /tmp/verify_${sc}.out ---"
    tail -15 "/tmp/verify_${sc}.out" | while IFS= read -r l; do say "        | $l"; done
  fi
  out=$(ls -dt results/${sc}_seed${SEED}_* 2>/dev/null | head -1)
  if [ -z "$out" ]; then bad "$sc: no results folder"; return; fi
  S="$out/server_summary.json"
  committed=$(jget "$S" committed_tasks)
  if [ "$committed" = "1000" ]; then ok "$sc: 1000/1000 tasks committed"; else bad "$sc: committed=$committed"; fi
  sum=$(jsum "$S" per_worker_completed)
  if [ "$sum" = "1000" ]; then ok "$sc: per-worker completions sum to 1000 (nothing counted twice)"; else bad "$sc: per-worker sum=$sum"; fi
  re=$(jget "$S" reassigned_task_count); du=$(jget "$S" duplicate_results_dropped)
  say "        reassigned=$re  duplicates_dropped=$du  completion_ms=$(jget "$S" total_completion_time_ms)"
  case "$sc" in
    baseline)
      if [ "$re" = "0" ] && [ "$du" = "0" ]; then ok "baseline: zero reassignments, zero duplicates"
      else bad "baseline: reassigned=$re duplicates=$du"; fi ;;
    crash)
      if [ -f "$out/kill_event.txt" ] && [ "${re:-0}" -ge 1 ]; then ok "crash: Worker 1 killed, $re task(s) reassigned, all completed"
      else bad "crash: kill_event.txt missing or no reassignment (reassigned=$re)"; fi ;;
    loss)
      if [ "${du:-0}" -gt 0 ]; then ok "loss: duplicate suppression triggered ($du results dropped)"
      else bad "loss: no duplicates were dropped"; fi ;;
    delay)
      if [ "$(ls "$out"/worker_*_summary.json 2>/dev/null | wc -l)" -eq 4 ]; then ok "delay: all 4 workers finished and wrote summaries"
      else bad "delay: a worker did not write its summary"; fi ;;
  esac
  if [ -s "$out/capture.pcap" ]; then ok "$sc: capture.pcap written"; else bad "$sc: capture.pcap missing or empty"; fi
  if [ -z "$(ip netns list 2>/dev/null)" ] && ! ip link show veth_host >/dev/null 2>&1 \
     && ! pgrep -f "tcpdump -i veth_host" >/dev/null 2>&1; then ok "$sc: no leftover namespace, veth or tcpdump"
  else bad "$sc: leftovers remain (namespace / veth / tcpdump)"; fi
}

if [ "${SKIP_NETEM:-0}" = "1" ]; then
  say "[SKIP] netem scenarios (SKIP_NETEM=1)"
else
  say "--- tools ---"
  for t in ip tc tcpdump; do check "tool present: $t" command -v "$t"; done
  sudo -v
  for sc in baseline crash loss delay; do run_scenario "$sc"; done
fi

say "=== RESULT: $PASS passed, $FAIL failed ==="
say "Report saved to: $REPORT"
[ "$FAIL" -eq 0 ]