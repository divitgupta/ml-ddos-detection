"""Train Random Forest, XGBoost and Isolation Forest, and save artifacts.

Pipeline order (leakage-safe, matches the synopsis):
  clean -> split -> FEATURE SELECTION on train -> scale on train -> train models.

Feature selection (efficiency): zero-variance features are dropped, then features
are ranked by Random Forest importance and kept until they cover 99% of the
importance mass. The supervised + anomaly models train on this smaller feature
set (faster, less overfit); the threshold baseline still sees all features.

Run:  python -m ddos.train
"""

from __future__ import annotations

import json

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler

from .config import Config, load_config
from .dataset import load_dataset
from .features import ATTACK_TYPE_COLUMN, FEATURE_COLUMNS, LABEL_COLUMN
from .models import (
    IsolationForestModel,
    RandomForestModel,
    ThresholdModel,
    XGBoostModel,
)
from .preprocess import SplitData, clean, imbalance_report, split_and_scale


def _pos_weight(y) -> float:
    y = np.asarray(y)
    pos = max(int((y == 1).sum()), 1)
    neg = int((y == 0).sum())
    return neg / pos


def select_features(X_train_raw, y_train, random_state: int):
    """Drop zero-variance features, then keep the most important ones.

    Returns (selected_features, importances_over_all_features).
    """
    var = X_train_raw.var()
    nonconst = [c for c in FEATURE_COLUMNS if float(var[c]) > 1e-9]

    rf = RandomForestClassifier(
        n_estimators=100, n_jobs=-1, random_state=random_state,
        class_weight="balanced", min_samples_leaf=2,
    )
    rf.fit(X_train_raw[nonconst], y_train)
    imp = {c: float(i) for c, i in zip(nonconst, rf.feature_importances_)}
    # Full-feature importance map (0 for dropped constants), for the report.
    full_imp = {c: imp.get(c, 0.0) for c in FEATURE_COLUMNS}

    total = sum(imp.values()) or 1.0
    ranked = sorted(nonconst, key=lambda c: imp[c], reverse=True)
    selected, cum = [], 0.0
    for c in ranked:
        selected.append(c)
        cum += imp[c] / total
        if cum >= 0.99 and len(selected) >= 5:
            break
    # Preserve FEATURE_COLUMNS order for a stable matrix layout.
    selected = [c for c in FEATURE_COLUMNS if c in selected]
    return selected, full_imp


def _save_live_sample(df, cfg: Config, n_per_class: int = 3000) -> None:
    """Save a small balanced sample so the live dashboard can replay real flows
    from the same distribution the models were trained on."""
    out = cfg.paths.data_processed / "live_sample.csv"
    parts = []
    for lbl, g in df.groupby(LABEL_COLUMN):
        parts.append(g.sample(n=min(n_per_class, len(g)), random_state=cfg.split.random_state))
    import pandas as pd
    sample = pd.concat(parts, ignore_index=True)
    sample = sample.sample(frac=1.0, random_state=cfg.split.random_state).reset_index(drop=True)
    sample[FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_TYPE_COLUMN]].to_csv(out, index=False)
    print(f"[train] saved live sample ({len(sample)} flows) to {out}")


def train_all(cfg: Config) -> dict:
    cfg.paths.ensure()

    print(f"[train] loading dataset (source={cfg.dataset_source}) ...")
    df = clean(load_dataset(cfg))
    report = imbalance_report(df)
    print(f"[train] {report['total']} flows | benign {report['benign']} "
          f"({report['benign_pct']:.1f}%) | attack {report['attack']} ({report['attack_pct']:.1f}%)")

    data: SplitData = split_and_scale(df, cfg.split)
    print(f"[train] split -> train {len(data.y_train)}, val {len(data.y_val)}, "
          f"test {len(data.y_test)}")

    # --- feature selection on the training split only ---
    selected, importances = select_features(
        data.X_train_raw, data.y_train, cfg.split.random_state)
    dropped = [c for c in FEATURE_COLUMNS if c not in selected]
    print(f"[train] feature selection: kept {len(selected)}/{len(FEATURE_COLUMNS)} "
          f"-> {selected}")
    print(f"[train] dropped: {dropped}")

    # Scale using the SELECTED features only, fit on train.
    scaler = StandardScaler().fit(data.X_train_raw[selected])

    Xtr = data.X_train_raw[selected]
    Xtr_scaled = scaler.transform(Xtr)
    spw = _pos_weight(data.y_train)

    rf = RandomForestModel(random_state=cfg.split.random_state).fit(Xtr, data.y_train)
    xgb = XGBoostModel(random_state=cfg.split.random_state,
                       scale_pos_weight=spw).fit(Xtr, data.y_train)
    iso = IsolationForestModel(random_state=cfg.split.random_state).fit(Xtr_scaled, data.y_train)
    thr = ThresholdModel(cfg=cfg.threshold)

    art = cfg.paths.artifacts
    joblib.dump(rf, art / "random_forest.joblib")
    joblib.dump(xgb, art / "xgboost.joblib")
    joblib.dump(iso, art / "isolation_forest.joblib")
    joblib.dump(scaler, art / "scaler.joblib")
    joblib.dump(thr, art / "threshold_baseline.joblib")

    metadata = {
        "dataset_source": cfg.dataset_source,
        "feature_columns": FEATURE_COLUMNS,
        "selected_features": selected,
        "dropped_features": dropped,
        "feature_importance": importances,
        "model_feature_importance": {
            "random_forest": {c: float(v) for c, v in zip(selected, rf.clf.feature_importances_)},
            "xgboost": {c: float(v) for c, v in zip(selected, xgb.clf.feature_importances_)},
        },
        "imbalance": report,
        "scale_pos_weight": spw,
        "sizes": {"train": int(len(data.y_train)), "val": int(len(data.y_val)),
                  "test": int(len(data.y_test))},
        "config": cfg.to_dict(),
    }
    (art / "metadata.json").write_text(json.dumps(metadata, indent=2))
    print(f"[train] saved artifacts to {art}")

    _save_live_sample(df, cfg)

    try:
        from . import cloud_sync
        n = cloud_sync.upload_artifacts(art)
        if n:
            print(f"[train] uploaded {n} artifacts to S3")
    except Exception as e:
        print(f"[train] S3 upload skipped: {e}")

    return metadata


def main():
    train_all(load_config())


if __name__ == "__main__":
    main()
