"""Models: Random Forest, XGBoost, Isolation Forest, and a threshold baseline.

Each model exposes a common interface so training and evaluation treat them
uniformly:
  - fit(X, y)                   (Isolation Forest ignores y / trains on benign)
  - predict(X)   -> 0/1 array   (1 = DDoS)
  - score(X)     -> float array (probability-like, higher = more suspicious)
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from xgboost import XGBClassifier

from .config import ThresholdBaseline
from .features import FEATURE_COLUMNS


class RandomForestModel:
    name = "RandomForest"
    needs_scaling = False  # trees are scale-invariant; use raw features

    def __init__(self, random_state: int = 42):
        self.clf = RandomForestClassifier(
            n_estimators=200,
            max_depth=None,
            min_samples_leaf=2,
            class_weight="balanced",
            n_jobs=-1,
            random_state=random_state,
        )

    def fit(self, X, y):
        self.clf.fit(X, y)
        return self

    def predict(self, X):
        return self.clf.predict(X).astype(int)

    def score(self, X):
        return self.clf.predict_proba(X)[:, 1]

    def feature_importance(self) -> dict[str, float]:
        return {k: float(v) for k, v in zip(FEATURE_COLUMNS, self.clf.feature_importances_)}


class XGBoostModel:
    name = "XGBoost"
    needs_scaling = False

    def __init__(self, random_state: int = 42, scale_pos_weight: float = 1.0):
        self.clf = XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.1,
            subsample=0.9,
            colsample_bytree=0.9,
            eval_metric="logloss",
            scale_pos_weight=scale_pos_weight,
            tree_method="hist",
            n_jobs=-1,
            random_state=random_state,
        )

    def fit(self, X, y):
        self.clf.fit(X, y)
        return self

    def predict(self, X):
        return self.clf.predict(X).astype(int)

    def score(self, X):
        return self.clf.predict_proba(X)[:, 1]

    def feature_importance(self) -> dict[str, float]:
        return {k: float(v) for k, v in zip(FEATURE_COLUMNS, self.clf.feature_importances_)}


class IsolationForestModel:
    """Unsupervised anomaly detector.

    Trained on benign flows only (the normal profile). At inference, flows that
    look anomalous relative to that profile are flagged. We map the raw anomaly
    score to [0, 1] with a fitted min/max so it reads like a probability.
    """

    name = "IsolationForest"
    needs_scaling = True  # distance-based; benefits from scaled inputs

    def __init__(self, random_state: int = 42, contamination: float = 0.1):
        self.clf = IsolationForest(
            n_estimators=200,
            contamination=contamination,
            n_jobs=-1,
            random_state=random_state,
        )
        self._lo = 0.0
        self._hi = 1.0

    def fit(self, X, y=None):
        # Work in numpy so feature-name metadata never mismatches at predict time.
        Xv = np.asarray(X)
        if y is not None:
            y = np.asarray(y)
            self.clf.fit(Xv[y == 0])      # benign profile only
        else:
            self.clf.fit(Xv)
        # Calibrate the score range on the full training matrix.
        raw = -self.clf.score_samples(Xv)  # higher = more anomalous
        self._lo, self._hi = float(np.min(raw)), float(np.max(raw))
        return self

    def score(self, X):
        raw = -self.clf.score_samples(np.asarray(X))
        span = max(self._hi - self._lo, 1e-9)
        return np.clip((raw - self._lo) / span, 0.0, 1.0)

    def predict(self, X):
        # sklearn: -1 = anomaly, 1 = normal -> map to 1 = DDoS.
        return (self.clf.predict(np.asarray(X)) == -1).astype(int)


@dataclass
class ThresholdModel:
    """Fixed-threshold baseline. A flow is DDoS if ANY threshold is exceeded.

    This is the strawman the ML models are measured against: simple, explainable,
    and prone to false alarms on genuine spikes.
    """

    cfg: ThresholdBaseline
    name: str = "ThresholdBaseline"
    needs_scaling: bool = False

    def fit(self, X, y=None):
        return self  # nothing to learn

    def predict(self, X: pd.DataFrame):
        X = pd.DataFrame(X, columns=FEATURE_COLUMNS)
        hit = (
            (X["packet_rate"] >= self.cfg.packet_rate)
            | (X["byte_rate"] >= self.cfg.byte_rate)
            | (X["conn_frequency"] >= self.cfg.conn_frequency)
            | (X["syn_ack_ratio"] >= self.cfg.syn_ack_ratio)
        )
        return hit.astype(int).to_numpy()

    def score(self, X: pd.DataFrame):
        """A crude 0-1 score: fraction of thresholds exceeded."""
        X = pd.DataFrame(X, columns=FEATURE_COLUMNS)
        checks = np.vstack(
            [
                (X["packet_rate"] >= self.cfg.packet_rate).to_numpy(),
                (X["byte_rate"] >= self.cfg.byte_rate).to_numpy(),
                (X["conn_frequency"] >= self.cfg.conn_frequency).to_numpy(),
                (X["syn_ack_ratio"] >= self.cfg.syn_ack_ratio).to_numpy(),
            ]
        )
        return checks.mean(axis=0)
