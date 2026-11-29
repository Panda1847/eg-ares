#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"
PORT="${ARES_WEB_PORT:-8787}"
URL="http://127.0.0.1:${PORT}/"

if ! python3 -c 'import fastapi, uvicorn' >/dev/null 2>&1; then
  echo "Ares web dependencies are missing. Run: python3 -m pip install -r requirements-web.txt" >&2
  exit 1
fi

if command -v firefox >/dev/null 2>&1; then
  python3 -m ares_pkg.web >"$ROOT/ares-web.log" 2>&1 &
  SERVER_PID=$!
  trap 'kill "$SERVER_PID" 2>/dev/null || true' EXIT INT TERM
  for _ in $(seq 1 30); do
    if curl -fsS "$URL/api/health" >/dev/null 2>&1; then break; fi
    sleep 0.2
  done
  firefox "$URL"
  wait "$SERVER_PID"
else
  echo "Firefox was not found. Start the server with:"
  echo "  PYTHONPATH=\"$ROOT\" python3 -m ares_pkg.web"
  echo "Then open $URL in Firefox."
  exec python3 -m ares_pkg.web
fi
