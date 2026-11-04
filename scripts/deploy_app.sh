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
tar --exclude='.venv' --exclude='data/raw/*' --exclude='data/processed/*' \
    --exclude='artifacts/*' --exclude='infra/.terraform*' \
    --exclude='__pycache__' --exclude='*.pyc' \
    -czf "$TARBALL" -C "$HERE" \
    src webapp dashboard tools requirements.txt config.yaml Makefile

echo ">> Copying app to ${IP} ..."
scp -o StrictHostKeyChecking=accept-new -i "$KEY" "$TARBALL" "${REMOTE}:/tmp/ddos_app.tar.gz"
rm -f "$TARBALL"

echo ">> Installing on host ..."
$SSH "$REMOTE" bash -s <<'REMOTE_SCRIPT'
set -euxo pipefail
APP_DIR="/opt/ddos"
sudo chown -R ec2-user:ec2-user "$APP_DIR"
tar -xzf /tmp/ddos_app.tar.gz -C "$APP_DIR"
cd "$APP_DIR"
mkdir -p data/raw data/processed artifacts
if [[ ! -d .venv ]]; then
  python3 -m venv .venv
fi
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

# Train models on the host (also uploads artifacts to S3 via cloud_sync).
set -a; source /etc/ddos.env; set +a
.venv/bin/python -m ddos.train
.venv/bin/python -m ddos.evaluate || true

sudo systemctl enable --now ddos-webapp.service
sudo systemctl enable --now ddos-dashboard.service
sudo systemctl enable --now ddos-detector.service
sleep 3
systemctl --no-pager --full status ddos-webapp.service  | head -5 || true
systemctl --no-pager --full status ddos-dashboard.service | head -5 || true
systemctl --no-pager --full status ddos-detector.service | head -5 || true
REMOTE_SCRIPT

echo ""
echo ">> Done."
echo "   Web service : http://${IP}:8000/"
echo "   Dashboard   : http://${IP}:8501/"
echo "   (both are restricted to the admin_cidr you set in terraform.tfvars)"
