#!/usr/bin/env bash
# Runs once when the Codespace is created: install deps and train the models so
# the dashboard is ready to launch.
set -euxo pipefail

python -m pip install --upgrade pip
pip install -r requirements.txt

# TShark, for the Live (TShark) source and the PCAP Analysis page (it also brings
# capinfos). Installed non-interactively: the "allow non-superusers to capture?"
# question is answered yes, so members of the `wireshark` group can capture, and
# this user is added to that group (open a new terminal or run `newgrp wireshark`).
# Optional: if it fails, setup continues and only those two features are missing.
if ! command -v tshark >/dev/null 2>&1; then
  if sudo apt-get update -qq \
     && echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections \
     && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends tshark; then
    sudo usermod -aG wireshark "$(whoami)" || true
  else
    echo "WARNING: TShark could not be installed; Live capture and PCAP analysis will be unavailable."
  fi
fi

# Train + evaluate so artifacts/ and metrics.json exist for the dashboard.
export PYTHONPATH=src
python -m ddos.train                 # legacy v1 models (imported as v1-legacy)
python -m ddos.evaluate || true
python -m ddos.model_trainer         # the 10 models + ensemble on the 28-feature schema (80:20 hold-out)

echo ""
echo "=================================================================="
echo " Setup complete. Start the dashboard with:"
echo "     make dashboard"
echo " then click 'Open in Browser' on the forwarded port 8501."
echo " (Live TShark capture: if it says 'permission denied', run"
echo "  'newgrp wireshark' in the terminal first, and use interface eth0.)"
echo "=================================================================="
