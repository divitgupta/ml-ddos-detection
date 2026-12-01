"""AWS integration: push metrics to CloudWatch and artifacts/logs to S3.

Everything here degrades gracefully: if boto3 or AWS credentials are missing
(e.g. running on a laptop), the calls become no-ops and print a notice, so the
rest of the pipeline keeps working off-cloud.
"""

from __future__ import annotations

import os
from pathlib import Path

try:
    import boto3  # type: ignore
    from botocore.exceptions import BotoCoreError, ClientError  # type: ignore
    _BOTO = True
except Exception:  # pragma: no cover - boto3 optional
    _BOTO = False

NAMESPACE = "MLDDoS"


def _enabled() -> bool:
    return _BOTO and bool(os.getenv("DDOS_AWS_REGION"))


def _region() -> str:
    return os.getenv("DDOS_AWS_REGION", "ap-southeast-2")


def _project() -> str:
    return os.getenv("DDOS_PROJECT", "ml-ddos-detection")


def put_window_metrics(
    benign: int, suspicious: int, ddos: int, mean_risk: float
) -> bool:
    """Publish per-window custom metrics. Returns True if sent."""
    if not _enabled():
        return False
    try:
        cw = boto3.client("cloudwatch", region_name=_region())
        dims = [{"Name": "Project", "Value": _project()}]
        cw.put_metric_data(
            Namespace=NAMESPACE,
            MetricData=[
                {"MetricName": "BenignFlowsPerWindow", "Value": benign, "Unit": "Count", "Dimensions": dims},
                {"MetricName": "SuspiciousFlowsPerWindow", "Value": suspicious, "Unit": "Count", "Dimensions": dims},
                {"MetricName": "DDoSFlowsPerWindow", "Value": ddos, "Unit": "Count", "Dimensions": dims},
                {"MetricName": "MeanRiskScore", "Value": float(mean_risk), "Unit": "None", "Dimensions": dims},
            ],
        )
        return True
    except (BotoCoreError, ClientError) as e:  # pragma: no cover
        print(f"[cloud_sync] CloudWatch put failed: {e}")
        return False


def upload_artifacts(artifacts_dir: str | Path, prefix: str = "artifacts") -> int:
    """Upload *.joblib / *.json / *.jsonl to the S3 bucket. Returns file count."""
    if not _enabled():
        return 0
    bucket = os.getenv("DDOS_S3_BUCKET")
    if not bucket:
        return 0
    try:
        s3 = boto3.client("s3", region_name=_region())
        count = 0
        for p in Path(artifacts_dir).glob("*"):
            if p.suffix in (".joblib", ".json", ".jsonl"):
                s3.upload_file(str(p), bucket, f"{prefix}/{p.name}")
                count += 1
        return count
    except (BotoCoreError, ClientError) as e:  # pragma: no cover
        print(f"[cloud_sync] S3 upload failed: {e}")
        return 0


def upload_file(path: str | Path, key: str) -> bool:
    if not _enabled():
        return False
    bucket = os.getenv("DDOS_S3_BUCKET")
    if not bucket:
        return False
    try:
        boto3.client("s3", region_name=_region()).upload_file(str(path), bucket, key)
        return True
    except (BotoCoreError, ClientError) as e:  # pragma: no cover
        print(f"[cloud_sync] S3 upload failed: {e}")
        return False
