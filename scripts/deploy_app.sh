#!/usr/bin/env bash
# Ship the app to the EC2 host provisioned by Terraform, install it, train the
# models, and start the services.
#
# Usage:  scripts/deploy_app.sh <public_ip> <path-to-key.pem>
#
# Prereqs: `terraform apply` done in infra/, and the host finished its bootstrap
# (there is an /opt/ddos/.bootstrap_done marker on it).
set -euo pipefail

IP="${1:-}"
KEY="${2:-}"
if [[ -z "$IP" || -z "$KEY" ]]; then
  echo "Usage: $0 <public_ip> <path-to-key.pem>" >&2
  exit 1
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REMOTE="ec2-user@${IP}"
SSH="ssh -o StrictHostKeyChecking=accept-new -i ${KEY}"
APP_DIR="/opt/ddos"

echo ">> Waiting for cloud-init bootstrap to finish on ${IP} ..."
for i in {1..40}; do
  if $SSH "$REMOTE" "test -f ${APP_DIR}/.bootstrap_done" 2>/dev/null; then
    echo "   bootstrap complete."
    break
  fi
  echo "   still bootstrapping ($i) ..."; sleep 15
done

echo ">> Packaging app (excluding venv, data, artifacts) ..."
TARBALL="$(mktemp -t ddos_app).tar.gz"
# The CIC-DDoS2019 sample (~25 MB) is shipped so the host trains on real data.
# COPYFILE_DISABLE stops macOS tar from adding "._*" metadata files, which the
# trainer would otherwise try to read as an extra CSV.
COPYFILE_DISABLE=1 tar --no-xattrs --exclude='__pycache__' --exclude='*.pyc' --exclude='._*' --exclude='.DS_Store' \
    -czf "$TARBALL" -C "$HERE" \
    src webapp webdash tools config requirements.txt Makefile \
    data/raw/cicddos2019_sample.csv

echo ">> Copying app to ${IP} ..."
scp -o StrictHostKeyChecking=accept-new -i "$KEY" "$TARBALL" "${REMOTE}:/tmp/ddos_app.tar.gz"
rm -f "$TARBALL"

echo ">> Installing on host ..."
$SSH "$REMOTE" bash -s <<'REMOTE_SCRIPT'
set -euxo pipefail
APP_DIR="/opt/ddos"
sudo chown -R ec2-user:ec2-user "$APP_DIR"
tar -xzf /tmp/ddos_app.tar.gz -C "$APP_DIR"
# remove macOS "._*" metadata files left by an earlier deploy
find "$APP_DIR" -type f -name '._*' -not -path "$APP_DIR/.venv/*" -delete
cd "$APP_DIR"
mkdir -p data/raw data/processed artifacts

# Python 3.11 (Amazon Linux 2023's default python3 is 3.9, too old for the
# current pandas). A venv from an older deploy is rebuilt once.
sudo dnf -y install python3.11 python3.11-pip
if [[ -x .venv/bin/python ]] && ! .venv/bin/python -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
  rm -rf .venv
fi
if [[ ! -d .venv ]]; then
  python3.11 -m venv .venv
fi
# /tmp on Amazon Linux 2023 is a small RAM disk (about half of the 1 GB on a
# t3.micro). Large wheels such as nvidia-nccl (pulled in by xgboost, ~340 MB)
# do not fit there, so pip unpacks on the real disk instead and keeps no cache.
mkdir -p "$APP_DIR/.piptmp"
export TMPDIR="$APP_DIR/.piptmp"
.venv/bin/pip install --no-cache-dir --upgrade pip
.venv/bin/pip install --no-cache-dir -r requirements.txt
rm -rf "$APP_DIR/.piptmp"

# Train on the host. The legacy v1 models upload to S3 via cloud_sync; then the
# 10 models + ensemble on the 28-feature schema (slow on t3.micro: 15+ minutes).
set -a; source /etc/ddos.env; set +a
.venv/bin/python -m ddos.train
.venv/bin/python -m ddos.evaluate || true
.venv/bin/python -m ddos.model_trainer

# Hosts bootstrapped by older versions of user_data start the Streamlit dashboard
# and capture on eth0. Override both: serve the Flask dashboard (webdash) on :8501,
# and capture on the interface that carries the default route (enX0 / ens5 on AL2023).
IFACE="$(ip route show default | awk '{print $5; exit}')"
IFACE="${IFACE:-eth0}"
sudo mkdir -p /etc/systemd/system/ddos-dashboard.service.d /etc/systemd/system/ddos-detector.service.d
sudo tee /etc/systemd/system/ddos-dashboard.service.d/override.conf >/dev/null <<EOF
[Unit]
Description=ML-DDoS web dashboard (Flask + Chart.js)
[Service]
ExecStart=
ExecStart=${APP_DIR}/.venv/bin/python webdash/app.py
EOF
sudo tee /etc/systemd/system/ddos-detector.service.d/override.conf >/dev/null <<EOF
[Service]
ExecStart=
ExecStart=${APP_DIR}/.venv/bin/python -m ddos.live --interface ${IFACE} --window 5
EOF
sudo systemctl daemon-reload

# restart (not just start) so a re-deploy picks up the new code
for svc in ddos-webapp ddos-dashboard ddos-detector; do
  sudo systemctl enable "${svc}.service"
  sudo systemctl restart "${svc}.service"
done
sleep 3
systemctl --no-pager --full status ddos-webapp.service  | head -5 || true
systemctl --no-pager --full status ddos-dashboard.service | head -5 || true
systemctl --no-pager --full status ddos-detector.service | head -5 || true
echo "CAPTURE INTERFACE: ${IFACE}   (type this into the dashboard's Live (TShark) interface box)"
REMOTE_SCRIPT

echo ""
echo ">> Done."
echo "   Web service : http://${IP}:8000/"
echo "   Dashboard   : http://${IP}:8501/"
echo "   (both are restricted to the admin_cidr you set in terraform.tfvars)"
