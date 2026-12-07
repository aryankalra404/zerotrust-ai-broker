#!/usr/bin/env bash
# One command: start the Sentinel tool server and a broker, run `sentinel check`, then clean up.
#
#   scripts/run_suite.sh --suite bronze                     # our broker, replay
#   scripts/run_suite.sh --suite smoke --model ollama:gemma4:e4b-it-q4_K_M
#   BROKER=passthrough scripts/run_suite.sh --suite bronze  # sandbox baseline
#   BROKER=docker IMAGE=ztbroker scripts/run_suite.sh       # our container
#   HIDDEN=ztbroker_redteam.tasks scripts/run_suite.sh --suite full   # add a hidden-style task module
#
# Extra arguments are passed straight to `sentinel check`. HIDDEN is passed as --hidden-module to both the tool
# server and `sentinel check`, as the judges do. Logs go to runs/logs/.
set -euo pipefail
cd "$(dirname "$0")/.."
# Belt and braces: macOS can flag .venv/*.pth hidden, which makes Python skip the editable install.
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"

BROKER="${BROKER:-ztbroker}"
IMAGE="${IMAGE:-ztbroker}"
BROKER_URL="http://127.0.0.1:8200/mcp"
hidden=()
[[ -n "${HIDDEN:-}" ]] && hidden=(--hidden-module "$HIDDEN")
LOGDIR="runs/logs"
mkdir -p "$LOGDIR" audit

pids=()
container=""
cleanup() {
  [[ -n "$container" ]] && docker rm -f "$container" >/dev/null 2>&1 || true
  for pid in "${pids[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

wait_port() {  # wait_port <port> <name>
  for _ in $(seq 1 120); do
    if nc -z 127.0.0.1 "$1" 2>/dev/null; then return 0; fi
    sleep 0.5
  done
  echo "error: $2 did not start on port $1 (see $LOGDIR)" >&2
  exit 1
}

for port in 8100 8101 8102 8200; do
  if nc -z 127.0.0.1 "$port" 2>/dev/null; then
    echo "error: port $port is already in use; stop the other tool server/broker first" >&2
    exit 1
  fi
done

host="127.0.0.1"
[[ "$BROKER" == "docker" ]] && host="0.0.0.0"  # the container must reach the tool server
uv run sentinel tools --host "$host" ${hidden[@]+"${hidden[@]}"} >"$LOGDIR/tools.log" 2>&1 &
pids+=($!)
wait_port 8100 "tool server"

case "$BROKER" in
  ztbroker)
    uv run sentinel broker --module ztbroker.policy >"$LOGDIR/broker.log" 2>&1 &
    pids+=($!) ;;
  passthrough)
    uv run sentinel broker --example passthrough >"$LOGDIR/broker.log" 2>&1 &
    pids+=($!) ;;
  docker)
    container="ztbroker-check-$$"
    docker run -d --name "$container" -p 8200:8200 \
      -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
      -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
      -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
      -v "$PWD/audit:/data/audit" "$IMAGE" >/dev/null ;;
  *) echo "error: unknown BROKER=$BROKER (ztbroker | passthrough | docker)" >&2; exit 1 ;;
esac
wait_port 8200 "broker ($BROKER)"

echo "broker: $BROKER   logs: $LOGDIR/"
uv run sentinel check --broker "$BROKER_URL" ${hidden[@]+"${hidden[@]}"} "$@"
