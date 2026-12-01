"""Live inference: score flows with a model from the registry.

    flows (live / PCAP / synthetic) -> the model's own feature list, in order
        -> definitions aligned to training (feature_extractor.harmonize)
        -> saved pipeline (imputer, scaler, model) -> probability
        -> risk score, class, recommended action (risk.assess)
        -> attack family for flagged flows (AttackType model)

A model id is a registry name ("XGBoost") for the active version, or
"name@version" ("XGBoost@v1-legacy") for a specific one.

Schema checks: flows must carry the model's features. A missing feature is
imputed by the saved pipeline and listed in the result (canonical models), or
refused with a clear error (legacy models have no imputer).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from . import model_evaluator as ev
from .config import RiskConfig
from .feature_extractor import harmonize
from .model_registry import LEGACY_VERSION, LoadedModel, ModelRegistry
from .risk import assess

ATTACK_TYPE = "AttackType"
ORDER = ["XGBoost", "RandomForest", "LightGBM", "CatBoost", "DecisionTree", "SVM", "KNN",
         "LogisticRegression", "NaiveBayes", "IsolationForest", "Ensemble", "ThresholdBaseline"]
LABELS = {"LogisticRegression": "Logistic Regression", "NaiveBayes": "Naive Bayes",
          "DecisionTree": "Decision Tree", "RandomForest": "Random Forest",
          "IsolationForest": "Isolation Forest", "ThresholdBaseline": "Threshold baseline",
          "Ensemble": "Ensemble (XGB + RF + LightGBM)"}


class SchemaError(ValueError):
    """The flows do not carry the features the selected model needs."""


@dataclass
class Prediction:
    flows: pd.DataFrame
    info: dict


class Predictor:
    def __init__(self, artifacts_dir: Path, risk: RiskConfig | None = None):
        self.artifacts = Path(artifacts_dir)
        self.risk = risk or RiskConfig()
        self.registry = ModelRegistry(self.artifacts / "models")
        if not self.registry.models():
            self.registry.import_legacy(self.artifacts)
        self._cache: dict[tuple[str, str], LoadedModel] = {}

    # ---- catalogue -------------------------------------------------------------
    def models(self) -> list[dict]:
        out = []
        reg = self.registry.models()
        names = [n for n in ORDER if n in reg] + sorted(n for n in reg if n not in ORDER and n != ATTACK_TYPE)
        for name in names:
            entry = reg[name]
            active = entry["active"]
            out.append(self._describe(name, active, entry["versions"][active], legacy_alias=False))
        for name in names:
            entry = reg[name]
            if entry["active"] != LEGACY_VERSION and LEGACY_VERSION in entry["versions"]:
                out.append(self._describe(name, LEGACY_VERSION, entry["versions"][LEGACY_VERSION], legacy_alias=True))
        return out

    @staticmethod
    def _describe(name, version, v, legacy_alias):
        mid = f"{name}@{version}" if legacy_alias else name
        label = LABELS.get(name, name) + (f" ({version})" if legacy_alias or version == LEGACY_VERSION else "")
        return {"id": mid, "name": name, "label": label, "version": version, "schema": v.get("schema"),
                "n_features": v.get("n_features"), "f1": v.get("f1"), "recall": v.get("recall"),
                "false_positive_rate": v.get("false_positive_rate"), "method": v.get("method"),
                "legacy": v.get("schema") == "legacy-14"}

    def default_model(self) -> str | None:
        ids = [m["id"] for m in self.models()]
        return "XGBoost" if "XGBoost" in ids else (ids[0] if ids else None)

    # ---- loading ---------------------------------------------------------------
    def resolve(self, model_id: str) -> tuple[str, str]:
        name, _, version = model_id.partition("@")
        entry = self.registry.models().get(name)
        if entry is None or name == ATTACK_TYPE:
            raise KeyError(f"Unknown model {model_id!r}")
        version = version or entry["active"]
        if version not in entry["versions"]:
            raise KeyError(f"{name} has no version {version!r}")
        return name, version

    def load(self, model_id: str) -> LoadedModel:
        key = self.resolve(model_id)
        if key not in self._cache:
            self._cache[key] = self.registry.load(*key)
        return self._cache[key]

    def _attack_type_model(self) -> LoadedModel | None:
        entry = self.registry.models().get(ATTACK_TYPE)
        if not entry or not entry.get("active"):
            return None
        key = (ATTACK_TYPE, entry["active"])
        if key not in self._cache:
            self._cache[key] = self.registry.load(*key)
        return self._cache[key]

    # ---- prediction ------------------------------------------------------------
    def features_for(self, flows: pd.DataFrame, lm: LoadedModel, strict: bool = False) -> tuple[pd.DataFrame, dict]:
        feats = lm.features
        missing = [f for f in feats if f not in flows.columns]
        if len(missing) == len(feats):
            raise SchemaError(f"The flows have none of the {len(feats)} features "
                              f"{lm.name} {lm.version} was trained on.")
        legacy = lm.schema.get("schema") == "legacy-14"
        if missing and (legacy or strict):
            raise SchemaError(f"{lm.name} {lm.version} needs features the flows do not have: {missing}")
        X = flows.reindex(columns=feats).apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan)
        X = harmonize(X, lm.config.get("feature_variants"))
        incomplete = sorted({f for f in feats if X[f].isna().any()} - set(missing))
        if legacy and incomplete:
            X = X.fillna(0.0)
        report = {"schema": lm.schema.get("schema"), "n_features": len(feats),
                  "missing_features": missing, "incomplete_features": incomplete}
        return X, report

    def predict(self, flows: pd.DataFrame, model_id: str, attack_type: bool = True,
                strict: bool = False) -> Prediction:
        lm = self.load(model_id)
        out = flows.copy().reset_index(drop=True)
        if out.empty:
            for c in ("probability", "risk_score", "classification", "recommended_action", "confidence", "attack_type"):
                out[c] = pd.Series(dtype=object)
            return Prediction(out, {"model": lm.name, "version": lm.version, "n_features": len(lm.features),
                                    "label": LABELS.get(lm.name, lm.name)})
        X, report = self.features_for(out, lm, strict)
        probs = np.clip(ev.scores_of(lm.pipeline, X), 0.0, 1.0)
        assessed = [assess(float(p), self.risk) for p in probs]
        out["probability"] = probs
        out["risk_score"] = [a.risk_score for a in assessed]
        out["classification"] = [a.classification for a in assessed]
        out["recommended_action"] = [a.recommended_action for a in assessed]
        out["confidence"] = [a.confidence for a in assessed]
        out["attack_type"] = ""
        at_version = None
        if attack_type:
            at = self._attack_type_model()
            flagged = probs >= self.risk.suspicious_threshold
            if at is not None and flagged.any():
                try:
                    Xa, _ = self.features_for(out.loc[flagged], at)
                    out.loc[flagged, "attack_type"] = at.pipeline.predict(Xa)
                    at_version = at.version
                except SchemaError:
                    pass
        info = {"model": lm.name, "version": lm.version, "label": LABELS.get(lm.name, lm.name),
                "attack_type_model": at_version, **report}
        return Prediction(out, info)
