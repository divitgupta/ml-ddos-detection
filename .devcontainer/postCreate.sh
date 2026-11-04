#!/usr/bin/env bash
# Runs once when the Codespace is created: install deps and train the models so
# the dashboard is ready to launch.
set -euxo pipefail

python -m pip install --upgrade pip
pip install -r requirements.txt

# Train + evaluate so artifacts/ and metrics.json exist for the dashboard.
export PYTHONPATH=src
python -m ddos.train
python -m ddos.evaluate || true

echo ""
echo "=================================================================="
echo " Setup complete. Start the dashboard with:"
echo "     make dashboard"
echo " then click 'Open in Browser' on the forwarded port 8501."
echo "=================================================================="
