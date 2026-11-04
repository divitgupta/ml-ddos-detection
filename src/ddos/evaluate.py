"""Evaluate the trained models on the held-out test set.

Metrics (all measured, never assumed):
  - accuracy, precision, recall, F1
  - detection latency: mean per-flow scoring time in milliseconds
  - per-attack-type detection rate (recall per flood type)
  - a side-by-side comparison with the threshold baseline

Run:  python -m ddos.evaluate
Writes artifacts/metrics.json and prints a table.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from .config import Config, load_config
from .dataset import load_dataset
from .features import FEATURE_COLUMNS
from .preprocess import clean, split_and_scale


def _measure_latency(model, X, repeats: int = 3) -> float:
    """Mean per-flow scoring time in milliseconds over a few repeats."""
    n = len(X)
    best = np.inf
    for _ in range(repeats):
        start = time.perf_counter()
        if hasattr(model, "score"):
            model.score(X)
        else:
            model.predict(X)
        elapsed = time.perf_counter() - start
        best = min(best, elapsed)
    return 1000.0 * best / max(n, 1)


def _metrics(y_true, y_pred) -> dict[str, float]:
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
    }


def _per_attack_recall(y_true, y_pred, attack_type: pd.Series) -> dict[str, float]:
    """Recall within each attack type (how many of that flood were caught)."""
    out: dict[str, float] = {}
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    for atype in sorted(attack_type.unique()):
        if atype == "BENIGN":
            continue
        mask = (attack_type.to_numpy() == atype) & (y_true == 1)
        if mask.sum() == 0:
            continue
        out[atype] = float(y_pred[mask].mean())  # fraction flagged as attack
    return out


def evaluate_all(cfg: Config) -> dict:
    art = cfg.paths.artifacts
    scaler = joblib.load(art / "scaler.joblib")

    meta = json.loads((art / "metadata.json").read_text())
    selected = meta.get("selected_features", FEATURE_COLUMNS)

    df = clean(load_dataset(cfg))
    data = split_and_scale(df, cfg.split)

    # ML models use the selected features; the threshold baseline uses all.
    X_sel = data.X_test_raw[selected]
    X_sel_scaled = pd.DataFrame(scaler.transform(X_sel), columns=selected)

    results: dict[str, dict] = {}

    model_files = {
        "RandomForest": ("random_forest.joblib", X_sel),
        "XGBoost": ("xgboost.joblib", X_sel),
        "IsolationForest": ("isolation_forest.joblib", X_sel_scaled),
        "ThresholdBaseline": ("threshold_baseline.joblib", data.X_test_raw),
    }

    for name, (fname, X_eval) in model_files.items():
        model = joblib.load(art / fname)
        y_pred = model.predict(X_eval)
        m = _metrics(data.y_test, y_pred)
        m["detection_latency_ms"] = round(_measure_latency(model, X_eval), 5)
        m["per_attack_recall"] = _per_attack_recall(
            data.y_test, y_pred, data.attack_type_test
        )
        m["confusion_matrix"] = confusion_matrix(data.y_test, y_pred).tolist()
        results[name] = m

    # False-positive rate on benign flows (the "false alarm" number the synopsis
    # cares about for genuine traffic spikes).
    for name, m in results.items():
        cm = np.array(m["confusion_matrix"])
        tn, fp = cm[0, 0], cm[0, 1]
        m["false_positive_rate"] = float(fp / max(tn + fp, 1))

    out = {
        "test_size": int(len(data.y_test)),
        "models": results,
    }
    (art / "metrics.json").write_text(json.dumps(out, indent=2))
    _print_table(results)
    print(f"\n[evaluate] wrote {art / 'metrics.json'}")
    return out


def _print_table(results: dict) -> None:
    cols = ["accuracy", "precision", "recall", "f1", "false_positive_rate",
            "detection_latency_ms"]
    header = f"{'model':<18}" + "".join(f"{c:>14}" for c in cols)
    print("\n" + header)
    print("-" * len(header))
    for name, m in results.items():
        row = f"{name:<18}"
        for c in cols:
            v = m[c]
            row += f"{v:>14.4f}" if isinstance(v, float) else f"{v:>14}"
        print(row)


def main():
    cfg = load_config()
    evaluate_all(cfg)


if __name__ == "__main__":
    main()
