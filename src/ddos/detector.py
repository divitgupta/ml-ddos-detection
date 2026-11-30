"""Detection engine used by the dashboards and the live service.

A thin wrapper over predictor.Predictor (the model registry), kept so existing
callers — webdash/app.py, the legacy Streamlit dashboard and live.py — work
unchanged. Model names are registry ids: "XGBoost" (active version) or
"XGBoost@v1-legacy".
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from .config import Config, load_config
from .predictor import Predictor
from .risk import RiskAssessment, assess


class Detector:
    def __init__(self, cfg: Config | None = None, model_name: str = "XGBoost"):
        self.cfg = cfg or load_config()
        self.predictor = Predictor(self.cfg.paths.artifacts, self.cfg.risk)
        self.model_name = model_name

    @property
    def available(self) -> list[str]:
        return [m["id"] for m in self.predictor.models()]

    def score(self, flows: pd.DataFrame, model_name: str | None = None) -> np.ndarray:
        """Per-flow attack probabilities (0-1)."""
        pred = self.predictor.predict(flows, model_name or self.model_name, attack_type=False)
        return pred.flows["probability"].to_numpy(dtype=float)

    def assess_flow(self, flow: dict, model_name: str | None = None) -> RiskAssessment:
        prob = float(self.score(pd.DataFrame([flow]), model_name)[0])
        return assess(prob, self.cfg.risk)

    def assess_batch(self, flows: pd.DataFrame, model_name: str | None = None) -> pd.DataFrame:
        """Score many flows; returns them with probability, risk, class, action and attack type."""
        return self.predictor.predict(flows, model_name or self.model_name).flows
