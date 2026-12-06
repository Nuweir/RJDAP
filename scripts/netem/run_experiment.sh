#!/usr/bin/env bash
# Run ONE scenario with ONE seed.
# Usage: bash scripts/netem/run_experiment.sh <baseline|crash|loss|delay|loss2|loss5> <seed>
#   loss   = 10% (mandatory "Severe Loss" scenario)
#   loss2  = 2%  \ intermediate points for the P2-19 multi-rate sweep
#   loss5  = 5%  /  (baseline = 0%, loss = 10% are the end points)
set -euo pipefail

SCENARIO=${1:?usage: $0 <baseline|crash|loss|delay|loss2|loss5> <seed>}
SEED=${2:?usage: $0 <baseline|crash|loss|delay|loss2|loss5> <seed>}
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"

NS=rjdap_hub
HUB_IF=veth_hub
HUB_IP=10.200.0.1
HOST_IP=10.200.0.2
PORT=9999
TASKS=1000
WORKERS=4
KILL_AFTER=50        # crash scenario: SIGKILL worker 1 after it has sent this many TASK_RESULTs
MAX_RUNTIME=120      # delay scenario needs ~40 s, so the 30 s default is too short

TS=$(date +%Y%m%d_%H%M%S)
RUN_ID="${SCENARIO}_seed${SEED}_${TS}"
OUT="$ROOT/results/$RUN_ID"
ME=$(id -un)
HOST_IF=veth_host
CAPTURE=${CAPTURE:-1}          # set CAPTURE=0 to skip the pcap
PCAP="$OUT/capture.pcap"
WPIDS=()
SERVER_PID=""
mkdir -p "$OUT"

cleanup() {
  set +e
  for p in "${WPIDS[@]:-}"; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null; done
  sudo pkill -INT -f "tcpdump -i $HOST_IF" 2>/dev/null
  sudo ip netns pids "$NS" 2>/dev/null | xargs -r sudo kill -9 2>/dev/null
  sudo ip netns exec "$NS" tc qdisc del dev "$HUB_IF" root 2>/dev/null
  bash "$ROOT/scripts/netem/topology.sh" down >/dev/null 2>&1
  [ -t 0 ] && stty sane 2>/dev/null
}
trap cleanup EXIT
trap 'echo "interrupted"; exit 130' INT TERM

apply_netem() {
  case "$SCENARIO" in
    delay) sudo ip netns exec "$NS" tc qdisc add dev "$HUB_IF" root netem delay 150ms ;;
    loss|loss2|loss5)
           case "$SCENARIO" in loss) LOSS_PCT=10 ;; loss2) LOSS_PCT=2 ;; loss5) LOSS_PCT=5 ;; esac
           sudo ip netns exec "$NS" tc qdisc add dev "$HUB_IF" root netem loss ${LOSS_PCT}% seed "$SEED" 2>/dev/null \
           || sudo ip netns exec "$NS" tc qdisc add dev "$HUB_IF" root netem loss ${LOSS_PCT}% ;;
    baseline|crash) ;;
    *) echo "unknown scenario: $SCENARIO" >&2; exit 2 ;;
  esac
  sudo ip netns exec "$NS" tc qdisc show dev "$HUB_IF" | tee "$OUT/netem_applied.txt"
}

start_capture() {
  [ "$CAPTURE" = "1" ] || return 0
  sudo tcpdump -i "$HOST_IF" -nn -U -s 0 -Z "$ME" -w "$PCAP" "udp port $PORT" \
    > "$OUT/tcpdump.stderr" 2>&1 &
  for _ in $(seq 1 150); do                      # wait up to 15 s instead of 3 s
    grep -q "listening on" "$OUT/tcpdump.stderr" 2>/dev/null && return 0
    [ -s "$PCAP" ] && return 0                   # the pcap file already exists: tcpdump is running
    sleep 0.1
  done
  echo "tcpdump did not start within 15 s:"; cat "$OUT/tcpdump.stderr"; pgrep -af tcpdump || true; exit 1
}

stop_capture() {
  [ "$CAPTURE" = "1" ] || return 0
  sleep 0.5                                       # let the last packets arrive
  sudo pkill -INT -f "tcpdump -i $HOST_IF" 2>/dev/null || true
  sleep 0.5                                       # let tcpdump flush and close the file
}
sudo -v                                          # ask for the sudo password once, up front
bash "$ROOT/scripts/netem/topology.sh" up
apply_netem
start_capture

# ---- server: inside the namespace, running as your normal user ----
sudo ip netns exec "$NS" sudo -u "$ME" env PYTHONPATH="$ROOT/src" python3 -m rjdap.server \
  --host "$HUB_IP" --port "$PORT" --tasks "$TASKS" --min-workers "$WORKERS" \
  --seed "$SEED" --max-runtime "$MAX_RUNTIME" --run-id "$RUN_ID" --scenario "$SCENARIO" \
  --log-file "$OUT/server.log" --summary-file "$OUT/server_summary.json" \
  --summary-csv "$OUT/run_summary.csv" --tasks-csv "$OUT/tasks.csv" \
  > "$OUT/server.stdout" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 50); do
  grep -q "Listening" "$OUT/server.stdout" 2>/dev/null && break
  sleep 0.1
done
grep -q "Listening" "$OUT/server.stdout" || { echo "server failed to start:"; cat "$OUT/server.stdout"; exit 1; }

# ---- workers: on the host side of the veth ----
for id in $(seq 1 "$WORKERS"); do
  PYTHONPATH="$ROOT/src" python3 -m rjdap.worker --worker-id "$id" \
    --server-host "$HUB_IP" --server-port "$PORT" --bind-host "$HOST_IP" \
    --max-runtime "$MAX_RUNTIME" \
    --log-file "$OUT/worker_${id}.log" --summary-file "$OUT/worker_${id}_summary.json" \
    > "$OUT/worker_${id}.stdout" 2>&1 &
  WPIDS+=("$!")
done

# ---- crash scenario: deterministic kill, triggered by a result count, not by time ----
if [ "$SCENARIO" = "crash" ]; then
  W1LOG="$OUT/worker_1.log"
  until [ -f "$W1LOG" ] && [ "$(grep -c 'dir=TX.*type=TASK_RESULT' "$W1LOG")" -ge "$KILL_AFTER" ]; do
    kill -0 "$SERVER_PID" 2>/dev/null || { echo "server ended before the kill point"; break; }
    sleep 0.005
  done
  kill -9 "${WPIDS[0]}" 2>/dev/null \
    && echo "$(date -u +%Y-%m-%dT%H:%M:%S.%NZ) SIGKILL worker 1 after >=${KILL_AFTER} results" | tee "$OUT/kill_event.txt"
  wait "${WPIDS[0]}" 2>/dev/null || true          # reap the killed process so it is not seen as alive
fi

while kill -0 "$SERVER_PID" 2>/dev/null; do sleep 0.2; done
SERVER_RC=0
wait "$SERVER_PID" || SERVER_RC=$?

# Workers normally exit when they receive SHUTDOWN. If that packet is lost (it can be,
# under 10% loss), stop them gracefully with SIGTERM so they still write their summary JSON.
for _ in $(seq 1 30); do
  ALIVE=0
  for p in "${WPIDS[@]}"; do kill -0 "$p" 2>/dev/null && ALIVE=1; done
  [ "$ALIVE" -eq 0 ] && break
  sleep 0.1
done
FORCED=""
for i in "${!WPIDS[@]}"; do
  if kill -0 "${WPIDS[$i]}" 2>/dev/null; then
    kill -TERM "${WPIDS[$i]}" 2>/dev/null || true
    FORCED="$FORCED worker$((i + 1))"
  fi
done
sleep 0.5
stop_capture

{
  echo "run_id=$RUN_ID"; echo "scenario=$SCENARIO"; echo "seed=$SEED"
  echo "git_commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo "kernel=$(uname -r)"; echo "server_exit_code=$SERVER_RC"
  echo "workers_stopped_by_runner=${FORCED:-none}"
} > "$OUT/meta.txt"

echo "---- $RUN_ID: server exit code $SERVER_RC ----"
cat "$OUT/server_summary.json" 2>/dev/null || echo "(no summary written)"
exit "$SERVER_RC"