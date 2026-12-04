#!/usr/bin/env bash
# P2-19: Multi-rate packet-loss sweep (0%, 2%, 5%, 10%) on the Command Hub's outbound link.
# 0%  -> scenario "baseline"   (already produced by run_all.sh)
# 10% -> scenario "loss"       (already produced by run_all.sh)
# This script only runs the two INTERMEDIATE points (loss2, loss5) with the same seeds, so the
# sweep is comparable to the mandatory campaign. Use SWEEP_FULL=1 to also re-run 0% and 10%.
# Usage: bash scripts/netem/run_loss_sweep.sh [repeats]     (default 5)
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
REPEATS=${1:-5}
BASE_SEED=2026
INDEX="$ROOT/results/run_index.csv"
trap 'echo "interrupted"; exit 130' INT TERM

mkdir -p "$ROOT/results"
[ -f "$INDEX" ] || echo "scenario,seed,exit_code,finished_utc" > "$INDEX"
sudo -v

SCENARIOS="loss2 loss5"
[ "${SWEEP_FULL:-0}" = "1" ] && SCENARIOS="baseline loss2 loss5 loss"

for scenario in $SCENARIOS; do
  for i in $(seq 0 $((REPEATS - 1))); do
    seed=$((BASE_SEED + i))
    echo "=== sweep: $scenario  seed=$seed  ($((i + 1))/$REPEATS) ==="
    bash "$ROOT/scripts/netem/run_experiment.sh" "$scenario" "$seed"
    rc=$?
    echo "$scenario,$seed,$rc,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$INDEX"
    sleep 1
  done
done
echo "Sweep finished. Next: python3 scripts/analysis/aggregate.py && python3 scripts/analysis/plot_results.py"
