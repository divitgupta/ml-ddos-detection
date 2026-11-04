"""Unified detection engine used by the dashboard and the live path.

Loads the trained artifacts once and scores flows. The SAME preprocessing
(scaler) that was fit at training time is reused here, so a flow seen live is
treated identically to a flow seen offline.
"""

from __future__ import annotations

from pathlib import Path

import json

import joblib
import numpy as np
import pandas as pd

from .config import Config, load_config
from .features import FEATURE_COLUMNS
from .risk import RiskAssessment, assess


class Detector:
    def __init__(self, cfg: Config | None = None, model_name: str = "XGBoost"):
        self.cfg = cfg or load_config()
        self.art = self.cfg.paths.artifacts
        self.model_name = model_name
        self._models: dict[str, object] = {}
        self.scaler = joblib.load(self.art / "scaler.joblib")
        # Which features the ML models were trained on (feature selection).
        meta_path = self.art / "metadata.json"
        if meta_path.exists():
            meta = json.loads(meta_path.read_text())
            self.selected_features = meta.get("selected_features", FEATURE_COLUMNS)
        else:
            self.selected_features = FEATURE_COLUMNS
        self._file = {
            "RandomForest": "random_forest.joblib",
            "XGBoost": "xgboost.joblib",
            "IsolationForest": "isolation_forest.joblib",
            "ThresholdBaseline": "threshold_baseline.joblib",
        }

    @property
    def available(self) -> list[str]:
        return [n for n, f in self._file.items() if (self.art / f).exists()]

    def _get(self, name: str):
        if name not in self._models:
            self._models[name] = joblib.load(self.art / self._file[name])
        return self._models[name]

    def _matrix(self, flows: pd.DataFrame, cols: list[str], scaled: bool) -> pd.DataFrame:
        X = flows[cols].copy()
        if scaled:
            return pd.DataFrame(self.scaler.transform(X), columns=cols)
        return X

    def score(self, flows: pd.DataFrame, model_name: str | None = None) -> np.ndarray:
        """Return per-flow attack probabilities (0-1)."""
        name = model_name or self.model_name
        model = self._get(name)
        # The threshold baseline reads all features; ML models use the selected set.
        if name == "ThresholdBaseline":
            cols, scaled = FEATURE_COLUMNS, False
        else:
            cols, scaled = self.selected_features, getattr(model, "needs_scaling", False)
        X = self._matrix(flows, cols, scaled)
        return np.asarray(model.score(X))

    def assess_flow(self, flow: dict, model_name: str | None = None) -> RiskAssessment:
        """Score a single flow (dict of features) and return a RiskAssessment."""
        row = pd.DataFrame([{c: flow.get(c, 0.0) for c in FEATURE_COLUMNS}])
        prob = float(self.score(row, model_name)[0])
        return assess(prob, self.cfg.risk)

    def assess_batch(
        self, flows: pd.DataFrame, model_name: str | None = None
    ) -> pd.DataFrame:
        """Score many flows and return a dataframe with risk columns appended."""
        probs = self.score(flows, model_name)
        out = flows.copy().reset_index(drop=True)
        assessments = [assess(p, self.cfg.risk) for p in probs]
        out["probability"] = probs
        out["risk_score"] = [a.risk_score for a in assessments]
        out["classification"] = [a.classification for a in assessments]
        out["recommended_action"] = [a.recommended_action for a in assessments]
        out["confidence"] = [a.confidence for a in assessments]
        return out
