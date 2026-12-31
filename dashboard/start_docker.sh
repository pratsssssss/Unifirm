#!/usr/bin/env bash
# Start the dashboard in a container (needs only Docker). Builds the small image unifirm-dashboard the first time.
# The code folder is mounted at the same path as on the host, so the runs it starts (run.sh -> docker) see the same
# paths; the host's Docker socket lets it start them. Listens on 127.0.0.1 only.
set -euo pipefail
D=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$D/.." && pwd); PORT=${PORT:-8000}
[ -f "$D/frontend/dist/index.html" ] || { echo "frontend/dist missing" >&2; exit 1; }
docker image inspect unifirm-dashboard >/dev/null 2>&1 || docker build -t unifirm-dashboard "$D"
SOCK=/var/run/docker.sock
echo "Dashboard: http://127.0.0.1:$PORT   (Ctrl-C to stop)"
TT=-i; [ -t 0 ] && TT=-it
exec docker run --rm $TT --name "unifirm-dashboard-$PORT" -p "127.0.0.1:$PORT:8000" \
  -v "$SOCK:$SOCK" --group-add "$(stat -c %g "$SOCK")" --user "$(id -u):$(id -g)" \
  -e PORT="$PORT" -v "$ROOT:$ROOT" -w "$D/backend" unifirm-dashboard \
  python -m uvicorn app:app --host 0.0.0.0 --port 8000 --log-level warning
