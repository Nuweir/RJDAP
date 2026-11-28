#!/usr/bin/env bash
# Run every scenario REPEATS times with consecutive seeds (default 5 x 4 = 20 runs).
# Usage: bash scripts/netem/run_all.sh [repeats]
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
REPEATS=${1:-5}
BASE_SEED=2026
INDEX="$ROOT/results/run_index.csv"
trap 'echo "interrupted"; exit 130' INT TERM

mkdir -p "$ROOT/results"
[ -f "$INDEX" ] || echo "scenario,seed,exit_code,finished_utc" > "$INDEX"
sudo -v

for scenario in baseline crash loss delay; do
  for i in $(seq 0 $((REPEATS - 1))); do
    seed=$((BASE_SEED + i))
    echo "=== $scenario  seed=$seed  ($((i + 1))/$REPEATS) ==="
    bash "$ROOT/scripts/netem/run_experiment.sh" "$scenario" "$seed"
    rc=$?
    echo "$scenario,$seed,$rc,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$INDEX"
    sleep 1
  done
done
echo "Finished. Index of runs: $INDEX"