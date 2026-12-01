#!/usr/bin/env bash
# Run the whole thing locally (no AWS): train, then start the web service and
# dashboard. Handy for developing and for a laptop demo.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$HERE"
export PYTHONPATH="src"

PY=".venv/bin/python"
[[ -x "$PY" ]] || PY="python3"

if [[ ! -f artifacts/models/registry.json ]]; then
  echo ">> Training models (first run, a few minutes) ..."
  $PY -m ddos.train
  $PY -m ddos.evaluate
  $PY -m ddos.model_trainer
fi

echo ">> Starting web service on :8000 ..."
$PY webapp/app.py >/tmp/ddos_webapp.log 2>&1 &
WEB_PID=$!
trap 'kill $WEB_PID 2>/dev/null || true' EXIT

echo ">> Launching dashboard on :8501 (Ctrl-C to stop) ..."
$PY webdash/app.py
