"""Benchmark metrics for every model, computed on data the model never trained on.

Per model:
  accuracy, precision, recall, F1, false-positive rate, false-negative rate,
  ROC-AUC, PR-AUC (average precision), confusion matrix, detection latency
  (ms per flow) and throughput (flows per second), plus ROC / precision-recall
  curve points (downsampled for charts) and recall per attack family.

A flow is predicted as attack when its score is >= 0.5 (every model's score is a
probability, or calibrated to behave like one). Recall and FPR are the headline
numbers for DDoS detection: missed attacks and false alarms.
"""

from __future__ import annotations

import time

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

DECISION_THRESHOLD = 0.5
CURVE_POINTS = 100


def scores_of(model, X) -> np.ndarray:
    """Attack probability / score in [0, 1] for each row."""
    if hasattr(model, "predict_proba"):
        return np.asarray(model.predict_proba(X))[:, 1]
    return np.asarray(model.score(X), dtype=float)


def predictions_of(model, X, scores: np.ndarray | None = None) -> np.ndarray:
    if hasattr(model, "decision_rule"):          # e.g. the threshold baseline: any rule hit
        return np.asarray(model.decision_rule(X)).astype(int)
    s = scores_of(model, X) if scores is None else scores
    return (s >= DECISION_THRESHOLD).astype(int)


def _downsample(xs: np.ndarray, ys: np.ndarray, n: int = CURVE_POINTS) -> list[list[float]]:
    if len(xs) <= n:
        idx = np.arange(len(xs))
    else:
        idx = np.unique(np.r_[np.linspace(0, len(xs) - 1, n).round().astype(int), len(xs) - 1])
    return [[round(float(xs[i]), 6), round(float(ys[i]), 6)] for i in idx]


def timing(model, X, repeats: int = 3) -> tuple[float, float]:
    """(latency in ms per flow, throughput in flows/s), best of `repeats` batch runs."""
    n = max(len(X), 1)
    best = np.inf
    for _ in range(repeats):
        t = time.perf_counter()
        scores_of(model, X)
        best = min(best, time.perf_counter() - t)
    best = max(best, 1e-9)
    return 1000.0 * best / n, n / best


def classification_metrics(y_true, y_pred, scores=None) -> dict:
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    out = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_positive_rate": float(fp / max(tn + fp, 1)),
        "false_negative_rate": float(fn / max(fn + tp, 1)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "n": int(len(y_true)),
    }
    both = len(np.unique(y_true)) == 2
    if scores is not None and both:
        out["roc_auc"] = float(roc_auc_score(y_true, scores))
        out["pr_auc"] = float(average_precision_score(y_true, scores))
    else:
        out["roc_auc"] = out["pr_auc"] = None
    return out


def evaluate(model, X, y, families: pd.Series | None = None, curves: bool = True,
             time_it: bool = True) -> dict:
    """Full benchmark of one fitted model on (X, y)."""
    s = scores_of(model, X)
    pred = predictions_of(model, X, s)
    m = classification_metrics(y, pred, s)
    if time_it:
        m["detection_latency_ms"], m["throughput_flows_per_s"] = timing(model, X)
    if curves and m["roc_auc"] is not None:
        fpr, tpr, _ = roc_curve(y, s)
        prec, rec, _ = precision_recall_curve(y, s)
        m["roc_curve"] = _downsample(fpr, tpr)
        m["pr_curve"] = _downsample(rec[::-1], prec[::-1])
    if families is not None:
        m["recall_by_family"] = recall_by_family(y, pred, families)
    return m


def recall_by_family(y_true, y_pred, families: pd.Series) -> dict[str, dict]:
    """Share of each attack family's flows that were flagged."""
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    fam = np.asarray(families)
    out = {}
    for f in sorted(set(fam[y_true == 1])):
        mask = (fam == f) & (y_true == 1)
        out[str(f)] = {"recall": float(y_pred[mask].mean()), "n": int(mask.sum())}
    return out


SUMMARY_KEYS = ["accuracy", "precision", "recall", "f1", "false_positive_rate",
                "false_negative_rate", "roc_auc", "pr_auc"]


def summarise_folds(fold_metrics: list[dict]) -> dict:
    """Mean and standard deviation of each metric across CV folds."""
    out = {}
    for k in SUMMARY_KEYS:
        vals = [f[k] for f in fold_metrics if f.get(k) is not None]
        if vals:
            out[k] = {"mean": float(np.mean(vals)), "std": float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0}
    return out


def format_table(rows: dict[str, dict], keys=("accuracy", "precision", "recall", "f1",
                                              "false_positive_rate", "roc_auc",
                                              "detection_latency_ms", "throughput_flows_per_s")) -> str:
    short = {"false_positive_rate": "FPR", "detection_latency_ms": "ms/flow",
             "throughput_flows_per_s": "flows/s", "roc_auc": "ROC-AUC"}
    head = f"{'model':<20}" + "".join(f"{short.get(k, k):>11}" for k in keys)
    lines = [head, "-" * len(head)]
    for name, m in rows.items():
        cells = []
        for k in keys:
            v = m.get(k)
            if v is None:
                cells.append(f"{'—':>11}")
            elif k == "throughput_flows_per_s":
                cells.append(f"{v:>11,.0f}")
            elif k == "detection_latency_ms":
                cells.append(f"{v:>11.5f}")
            else:
                cells.append(f"{v:>11.4f}")
        lines.append(f"{name:<20}" + "".join(cells))
    return "\n".join(lines)
