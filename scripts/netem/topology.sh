#!/usr/bin/env bash
# Usage: bash scripts/netem/topology.sh up|down
set -euo pipefail

NS=rjdap_hub
HUB_IF=veth_hub
HOST_IF=veth_host
HUB_IP=10.200.0.1
HOST_IP=10.200.0.2

up() {
  down                                    # start clean, ignore leftovers
  sudo ip netns add "$NS"
  sudo ip link add "$HOST_IF" type veth peer name "$HUB_IF"
  sudo ip link set "$HUB_IF" netns "$NS"
  sudo ip addr add "$HOST_IP/24" dev "$HOST_IF"
  sudo ip link set "$HOST_IF" up
  sudo ip netns exec "$NS" ip addr add "$HUB_IP/24" dev "$HUB_IF"
  sudo ip netns exec "$NS" ip link set "$HUB_IF" up
  sudo ip netns exec "$NS" ip link set lo up
  echo "topology up: server side $HUB_IP (ns $NS), worker side $HOST_IP"
}

down() {
  sudo ip netns del "$NS" 2>/dev/null || true     # also removes the veth pair
  sudo ip link del "$HOST_IF" 2>/dev/null || true
}

case "${1:-}" in
  up) up ;;
  down) down; echo "topology down" ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac