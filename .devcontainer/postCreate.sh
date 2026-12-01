#!/usr/bin/env bash
# Runs once when the Codespace is created: install dependencies, set up TShark for
# live capture and PCAP analysis, and train the models. The dashboard itself is
# started by start-dashboard.sh (postStartCommand), which runs right after this.
set -euxo pipefail
cd "$(dirname "$0")/.."

python -m pip install --upgrade pip
pip install -r requirements.txt

# TShark (brings dumpcap and capinfos). The "allow non-superusers to capture?"
# question is answered yes; dumpcap is then made executable by everyone, with the
# capture capabilities attached, so the dashboard can capture without root and
# without a new login to pick up the wireshark group.
# Optional: if any of this fails, setup continues without Live capture.
setup_tshark() {
  if ! command -v tshark >/dev/null 2>&1; then
    sudo apt-get update -qq &&
    echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections &&
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends tshark iproute2 ||
    return 1
  fi
  sudo usermod -aG wireshark "$(whoami)" || true
  local dumpcap
  dumpcap="$(command -v dumpcap || echo /usr/bin/dumpcap)"
  sudo chmod 0755 "$dumpcap"
  sudo setcap cap_net_raw,cap_net_admin+eip "$dumpcap"
  # Without NET_ADMIN in the container, a binary that asks for it cannot run at all;
  # capturing works with NET_RAW alone, so fall back to that.
  if ! timeout 15 tshark -i eth0 -a duration:1 -q >/dev/null 2>&1; then
    sudo setcap cap_net_raw+eip "$dumpcap"
  fi
  timeout 15 tshark -i eth0 -a duration:1 -q >/dev/null 2>&1
}
set +e
setup_tshark
tshark_ok=$?
set -e
if [ "$tshark_ok" -eq 0 ]; then
  echo "Live capture on eth0: OK"
else
  echo "WARNING: live capture is not available; the Synthetic and PCAP sources still work."
fi

# Train + evaluate so the model registry exists before the dashboard starts.
export PYTHONPATH=src
python -m ddos.train                 # legacy v1 models (imported as v1-legacy)
python -m ddos.evaluate || true
python -m ddos.model_trainer         # the 10 models + ensemble on the 28-feature schema (80:20 hold-out)
python -m ddos.dataset_loader        # profile data/raw/ for the Dataset Manager

echo ""
echo "=================================================================="
echo " Setup complete. The dashboard starts on port 8501 by itself"
echo " (Ports tab -> 'DDoS dashboard' -> Open in Browser)."
echo " Restart it any time with:  bash .devcontainer/start-dashboard.sh"
echo "=================================================================="
