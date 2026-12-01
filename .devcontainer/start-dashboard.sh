#!/usr/bin/env bash
# Start the dashboard on port 8501 in the background (Codespaces runs this on every
# start). Safe to run again: an already running dashboard is restarted, so code
# changes are picked up. Log: /tmp/dashboard.log
cd "$(dirname "$0")/.."

pkill -f "python webdash/app.py" 2>/dev/null && sleep 1
PYTHONPATH=src nohup setsid python webdash/app.py >/tmp/dashboard.log 2>&1 </dev/null &

for _ in $(seq 1 60); do
  if curl -fsS -o /dev/null http://localhost:8501/api/schema 2>/dev/null; then
    echo "Dashboard running on port 8501 (Ports tab -> 'DDoS dashboard')."
    exit 0
  fi
  sleep 1
done
echo "The dashboard did not start; last lines of /tmp/dashboard.log:"
tail -n 30 /tmp/dashboard.log
exit 1
