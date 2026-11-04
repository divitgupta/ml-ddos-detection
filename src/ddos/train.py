"""Train Random Forest, XGBoost and Isolation Forest, and save artifacts.

Run:  python -m ddos.train
Artifacts land in artifacts/:
  - random_forest.joblib, xgboost.joblib, isolation_forest.joblib
  - scaler.joblib
  - metadata.json  (imbalance report, feature order, feature importances, config)
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib

from .config import Config, load_config
from .dataset import load_dataset
from .features import FEATURE_COLUMNS
from .models import (
    IsolationForestModel,
    RandomForestModel,
    ThresholdModel,
    XGBoostModel,
)
from .preprocess import SplitData, clean, imbalance_report, split_and_scale


def _pos_weight(y) -> float:
    import numpy as np

    y = np.asarray(y)
    pos = max(int((y == 1).sum()), 1)
    neg = int((y == 0).sum())
    return neg / pos


def train_all(cfg: Config) -> dict:
    cfg.paths.ensure()

    print(f"[train] loading dataset (source={cfg.dataset_source}) ...")
    df = load_dataset(cfg)
    df = clean(df)
    report = imbalance_report(df)
    print(
        f"[train] {report['total']} flows | "
        f"benign {report['benign']} ({report['benign_pct']:.1f}%) | "
        f"attack {report['attack']} ({report['attack_pct']:.1f}%)"
    )

    data: SplitData = split_and_scale(df, cfg.split)
    print(
        f"[train] split -> train {len(data.y_train)}, "
        f"val {len(data.y_val)}, test {len(data.y_test)} "
        "(scaler fit on train only)"
    )

    spw = _pos_weight(data.y_train)

    # --- Random Forest & XGBoost on raw (unscaled) features (trees) ---
    rf = RandomForestModel(random_state=cfg.split.random_state)
    rf.fit(data.X_train_raw, data.y_train)

    xgb = XGBoostModel(random_state=cfg.split.random_state, scale_pos_weight=spw)
    xgb.fit(data.X_train_raw, data.y_train)

    # --- Isolation Forest on scaled features, trained on benign only ---
    iso = IsolationForestModel(random_state=cfg.split.random_state)
    iso.fit(data.X_train, data.y_train)

    # --- Threshold baseline (no training) ---
    thr = ThresholdModel(cfg=cfg.threshold)

    # Save artifacts.
    art = cfg.paths.artifacts
    joblib.dump(rf, art / "random_forest.joblib")
    joblib.dump(xgb, art / "xgboost.joblib")
    joblib.dump(iso, art / "isolation_forest.joblib")
    joblib.dump(data.scaler, art / "scaler.joblib")
    joblib.dump(thr, art / "threshold_baseline.joblib")

    metadata = {
        "feature_columns": FEATURE_COLUMNS,
        "imbalance": report,
        "scale_pos_weight": spw,
        "feature_importance": {
            "random_forest": rf.feature_importance(),
            "xgboost": xgb.feature_importance(),
        },
        "config": cfg.to_dict(),
        "sizes": {
            "train": int(len(data.y_train)),
            "val": int(len(data.y_val)),
            "test": int(len(data.y_test)),
        },
    }
    (art / "metadata.json").write_text(json.dumps(metadata, indent=2))
    print(f"[train] saved artifacts to {art}")

    # If running on the cloud host (DDOS_S3_BUCKET set), back artifacts up to S3.
    try:
        from . import cloud_sync

        n = cloud_sync.upload_artifacts(art)
        if n:
            print(f"[train] uploaded {n} artifacts to S3")
    except Exception as e:  # never fail training because of a cloud hiccup
        print(f"[train] S3 upload skipped: {e}")

    return metadata


def main():
    cfg = load_config()
    train_all(cfg)


if __name__ == "__main__":
    main()
