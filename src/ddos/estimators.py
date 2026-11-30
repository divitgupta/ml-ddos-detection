"""Custom estimators saved inside model pipelines.

They live in their own importable module (not model_trainer) so pickled models
reference `ddos.estimators.*` and load anywhere — including after training with
`python -m ddos.model_trainer`, where the trainer itself is `__main__`.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, ClassifierMixin, clone
from sklearn.ensemble import IsolationForest


def log1p_nonneg(X):
    """Flow features are heavy-tailed counts and rates: compress before scaling."""
    return np.log1p(np.clip(np.asarray(X, dtype=float), 0, None))


class BenignIsolationForest(ClassifierMixin, BaseEstimator):
    """Isolation Forest used as an anomaly detector, not a classifier.

    fit() uses BENIGN rows only: 80% build the forest, the other 20% (benign
    validation) calibrate the score. No attack labels are used.

    predict_proba() maps the anomaly score to a probability-like value:
      0.5 = as unusual as the `percentile` (95th) of normal validation flows
            -> the decision threshold (SUSPICIOUS from here);
      0.9 = as unusual as the `high_percentile` (99.5th) of normal flows
            -> DDoS / block territory in the risk bands.
    """

    def __init__(self, percentile: float = 95.0, n_estimators: int = 200,
                 calibration_fraction: float = 0.2, random_state: int = 42,
                 high_percentile: float = 99.5):
        self.percentile = percentile
        self.high_percentile = high_percentile
        self.n_estimators = n_estimators
        self.calibration_fraction = calibration_fraction
        self.random_state = random_state

    def fit(self, X, y):
        X, y = np.asarray(X, dtype=float), np.asarray(y)
        benign = X[y == 0]
        if len(benign) < 20:
            raise ValueError("Isolation Forest needs at least 20 benign training flows.")
        rng = np.random.default_rng(self.random_state)
        order = rng.permutation(len(benign))
        n_cal = max(int(len(benign) * self.calibration_fraction), 10)
        cal, build = benign[order[:n_cal]], benign[order[n_cal:]]
        self.forest_ = IsolationForest(n_estimators=self.n_estimators, random_state=self.random_state,
                                       n_jobs=-1).fit(build)
        s = self.anomaly_score(cal)
        self.threshold_ = float(np.percentile(s, self.percentile))
        high = float(np.percentile(s, max(self.high_percentile, self.percentile)))
        self.scale_ = float(max(high - self.threshold_, np.std(s) * 0.5, 1e-6))
        self.n_benign_fit_, self.n_benign_calibration_ = len(build), len(cal)
        self.classes_ = np.array([0, 1])
        return self

    def anomaly_score(self, X):
        return -self.forest_.score_samples(np.asarray(X, dtype=float))   # higher = stranger

    def predict_proba(self, X):
        # z = 0 at the 95th percentile of normal flows, z = 1 at the 99.5th.
        z = (self.anomaly_score(X) - self.threshold_) / self.scale_
        p = 1.0 / (1.0 + np.exp(-np.log(9.0) * np.clip(z, -50, 50)))
        return np.column_stack([1 - p, p])

    def predict(self, X):
        return (self.predict_proba(X)[:, 1] >= 0.5).astype(int)


class SoftVoteEnsemble(ClassifierMixin, BaseEstimator):
    """Average of the members' attack probabilities."""

    def __init__(self, members=None):
        self.members = members

    def fit(self, X, y):
        self.fitted_ = [(n, clone(m).fit(X, y)) for n, m in self.members]
        self.classes_ = np.array([0, 1])
        return self

    def predict_proba(self, X):
        return np.mean([m.predict_proba(X) for _, m in self.fitted_], axis=0)

    def predict(self, X):
        return (self.predict_proba(X)[:, 1] >= 0.5).astype(int)


class ThresholdRules(BaseEstimator):
    """Fixed-threshold baseline on canonical features: attack if ANY rule fires."""

    def __init__(self, features=None, packet_rate: float = 5000.0, byte_rate: float = 4e6,
                 syn_ack_ratio: float = 3.0):
        self.features = features
        self.packet_rate = packet_rate
        self.byte_rate = byte_rate
        self.syn_ack_ratio = syn_ack_ratio

    def fit(self, X, y=None):
        self.classes_ = np.array([0, 1])
        return self

    def _checks(self, X) -> np.ndarray:
        X = X if isinstance(X, pd.DataFrame) else pd.DataFrame(X, columns=self.features)
        checks = []
        if "flow_packets_per_s" in X:
            checks.append(X["flow_packets_per_s"].to_numpy() >= self.packet_rate)
        if "flow_bytes_per_s" in X:
            checks.append(X["flow_bytes_per_s"].to_numpy() >= self.byte_rate)
        if "syn_count" in X and "ack_count" in X:
            checks.append((X["syn_count"] / (X["ack_count"] + 1.0)).to_numpy() >= self.syn_ack_ratio)
        return np.vstack(checks) if checks else np.zeros((1, len(X)), dtype=bool)

    def predict_proba(self, X):
        s = np.nan_to_num(self._checks(X).mean(axis=0).astype(float))
        return np.column_stack([1 - s, s])

    def decision_rule(self, X):
        return self._checks(X).any(axis=0).astype(int)
