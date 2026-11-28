#!/usr/bin/env bash
# Stop any running experiment cleanly (same effect as Ctrl+C).
pkill -INT -f run_experiment.sh
pkill -INT -f run_all.sh
sleep 2
bash "$(dirname "${BASH_SOURCE[0]}")/topology.sh" down
pkill -f "rjdap\.(server|worker)" || true