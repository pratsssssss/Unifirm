#!/usr/bin/env bash
# Start the dashboard on this machine: http://127.0.0.1:${PORT:-8000}
#
# First start: creates dashboard/.venv and installs the pinned packages from dashboard/wheels/ (shipped, no network
# needed; Python 3.10-3.14 on x86_64 or arm64 Linux). Only if that fails does it try the internet (pypi).
# The dashboard itself needs no Docker; starting runs from it needs Docker and the image unifirm:1.0.
# No Python 3.10+ here? ./start_docker.sh runs the same dashboard in a container.
set -euo pipefail
cd "$(dirname "$0")"
PORT=${PORT:-8000}
die() { echo "start.sh: $*" >&2; exit 1; }

command -v python3 >/dev/null || die "python3 not found. Install Python 3.10 or newer, or use ./start_docker.sh"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
  || die "Python 3.10 or newer needed (found $(python3 --version 2>&1)). Use ./start_docker.sh instead"
[ -f frontend/dist/index.html ] || die "frontend/dist is missing (it is shipped built; rebuild: cd frontend && npm ci && npm run build)"

# a usable venv = its python runs and imports the server packages; anything else is rebuilt
if ! .venv/bin/python -c 'import fastapi, uvicorn, multipart' >/dev/null 2>&1; then
  rm -rf .venv
  echo "first start: creating dashboard/.venv ..."
  python3 -m venv .venv >/dev/null 2>&1 || { rm -rf .venv
    die "python3 -m venv failed: the venv module is missing (Debian/Ubuntu: sudo apt install python3-venv). Or use ./start_docker.sh"; }
  if .venv/bin/python -m pip install --quiet --no-index --find-links wheels -r requirements.txt 2>/dev/null; then
    echo "packages installed from dashboard/wheels (offline)"
  else
    echo "no matching wheels for $(python3 --version 2>&1) on $(uname -m); trying the internet (pypi) ..."
    .venv/bin/python -m pip install --quiet --timeout 60 --retries 5 -r requirements.txt \
      || { rm -rf .venv; die "could not install the packages (no matching wheel and no network). Use ./start_docker.sh"; }
  fi
fi

if command -v docker >/dev/null && docker image inspect "${UNIFIRM_IMAGE:-unifirm:1.0}" >/dev/null 2>&1; then :
else echo "note: Docker or the image ${UNIFIRM_IMAGE:-unifirm:1.0} is not available: finished runs can be read, new runs cannot be started" >&2
fi
echo "Dashboard: http://127.0.0.1:$PORT   (Ctrl-C to stop)"
PY=$PWD/.venv/bin/python
cd backend
PORT=$PORT exec "$PY" -m uvicorn app:app --host 127.0.0.1 --port "$PORT" --log-level warning
