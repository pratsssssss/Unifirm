#!/usr/bin/env bash
# saptang/live/start.sh: start the real app's dashboard and print its link.
# Firmware files in ../firmware are added to the dashboard library at start.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
export PORT=${PORT:-8000}
FW_DIR=${FW_DIR:-$HERE/../firmware}
export UNIFIRM_IMAGE=${UNIFIRM_IMAGE:-unifirm:1.0}
export DATA_DIR=${DATA_DIR:-$HERE/dashboard/data}
LOG=$HERE/dashboard-server.log
URL=http://127.0.0.1:$PORT

# Demo mode (default): skips or caps the slow stages around the fuzz so a short run ends in minutes.
# Skipped: request-sequence seeds (STATEFUL=0, about 2-5 min) and root-cause triage (RCTRIAGE=0, about 2 min).
# Capped: coverage replay and finding replays (30 s each). The fuzz stage itself is untouched.
# DEMO_FAST=0 ./start.sh runs the full pipeline (about 15-20 min even for a 60 s fuzz). Any of these can be set by hand.
if [ "${DEMO_FAST:-1}" = 1 ]; then
  export STATEFUL=${STATEFUL:-0} RCTRIAGE=${RCTRIAGE:-0} COV_SECS=${COV_SECS:-30} FINALIZE_SECS=${FINALIZE_SECS:-30}
fi

command -v docker >/dev/null || { echo "docker not found"; exit 1; }
docker image inspect "$UNIFIRM_IMAGE" >/dev/null 2>&1 || { echo "image $UNIFIRM_IMAGE not loaded: build it first (docker build -t $UNIFIRM_IMAGE .)"; exit 1; }
if curl -fsS -o /dev/null "$URL/api/system" 2>/dev/null; then echo "something already answers on $URL: stop it or set PORT"; exit 1; fi

"$HERE/dashboard/start.sh" > "$LOG" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null; wait $SRV 2>/dev/null' EXIT INT TERM
for _ in $(seq 1 150); do
  curl -fsS -o /dev/null "$URL/api/system" 2>/dev/null && break
  kill -0 $SRV 2>/dev/null || { echo "dashboard did not start:"; tail -n 20 "$LOG"; exit 1; }
  sleep 0.2
done
curl -fsS -o /dev/null "$URL/api/system" || { echo "dashboard did not answer in 30 s"; tail -n 20 "$LOG"; exit 1; }

n=0
shopt -s nullglob
for f in "$FW_DIR"/*; do
  [ -f "$f" ] || continue
  if curl -fsS -o /dev/null -F "file=@$f" "$URL/api/firmware"; then n=$((n+1)); else echo "could not add $(basename "$f")"; fi
done
echo "firmware in library: $n (from $FW_DIR)"
echo
echo "Dashboard: $URL"
echo "(Ctrl-C stops it)"
wait $SRV
