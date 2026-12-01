#!/usr/bin/env bash
# Convenience: create an EC2 key pair in the target region and save the .pem.
# Usage:  scripts/create_key.sh <key-name> [region]
set -euo pipefail

NAME="${1:-ml-ddos-key}"
REGION="${2:-ap-southeast-2}"
OUT="${NAME}.pem"

if ! command -v aws >/dev/null 2>&1; then
  echo "AWS CLI not found. Install it and run 'aws configure' first." >&2
  exit 1
fi

echo ">> Creating key pair '${NAME}' in ${REGION} ..."
aws ec2 create-key-pair \
  --key-name "$NAME" \
  --region "$REGION" \
  --query 'KeyMaterial' --output text > "$OUT"
chmod 600 "$OUT"

echo ">> Saved private key to ${OUT} (chmod 600)."
echo "   Put  key_name = \"${NAME}\"  in infra/terraform.tfvars"
echo "   Your current public IP (for admin_cidr): $(curl -s ifconfig.me)/32"
