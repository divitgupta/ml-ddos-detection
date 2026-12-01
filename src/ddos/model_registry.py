"""Model registry: every trained model version with its preprocessing and schema.

Layout:
  artifacts/models/registry.json                  index + active version per model
  artifacts/models/<model>/<version>/
      pipeline.joblib     fitted pipeline (imputer -> [log1p + scaler] -> model)
      schema.json         the exact input features, in order
      config.json         dataset(s), methodology, split, parameters, seed
      metrics.json        validation (CV) and final hold-out metrics

The fixed-threshold baseline from the first (14-feature) pipeline is imported
as "ThresholdBaseline" version "v1-legacy", so the rules can be compared live
with the ML models.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,40}$")
_VERSION = re.compile(r"^v\d+(-[a-z0-9-]+)?$")
LEGACY_VERSION = "v1-legacy"


@dataclass
class LoadedModel:
    name: str
    version: str
    pipeline: object
    schema: dict
    config: dict
    metrics: dict

    @property
    def features(self) -> list[str]:
        return list(self.schema["features"])


class LegacyModel:
    """Wraps a pre-v2 model (14-feature schema + separate scaler) as a pipeline."""

    def __init__(self, model, scaler, features: list[str], needs_scaling: bool):
        self.model, self.scaler = model, scaler
        self.features, self.needs_scaling = list(features), bool(needs_scaling)

    def _x(self, X):
        X = pd.DataFrame(X, columns=self.features) if not isinstance(X, pd.DataFrame) else X[self.features]
        return self.scaler.transform(X) if self.needs_scaling and self.scaler is not None else X

    def predict_proba(self, X):
        s = np.asarray(self.model.score(self._x(X)), dtype=float)
        return np.column_stack([1 - s, s])

    def decision_rule(self, X):
        return np.asarray(self.model.predict(self._x(X))).astype(int)


class ModelRegistry:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.index_path = self.root / "registry.json"

    # ---- index ---------------------------------------------------------------
    def _index(self) -> dict:
        if self.index_path.exists():
            return json.loads(self.index_path.read_text())
        return {"models": {}}

    def _write_index(self, idx: dict) -> None:
        tmp = self.index_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(idx, indent=2))
        tmp.replace(self.index_path)

    def models(self) -> dict:
        return self._index()["models"]

    def next_version(self, name: str) -> str:
        versions = self.models().get(name, {}).get("versions", {})
        nums = [int(m.group(1)) for v in versions if (m := re.match(r"^v(\d+)", v))]
        return f"v{max(nums + [1]) + 1}"

    # ---- save / load ---------------------------------------------------------
    def save(self, name: str, pipeline, features: list[str], config: dict, metrics: dict,
             version: str | None = None, activate: bool = True, schema_name: str = "canonical-v2") -> str:
        if not _NAME.match(name):
            raise ValueError(f"Invalid model name {name!r}")
        version = version or self.next_version(name)
        if not _VERSION.match(version):
            raise ValueError(f"Invalid version {version!r}")
        folder = self.root / name / version
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True)
        joblib.dump(pipeline, folder / "pipeline.joblib")
        if b"__main__" in (folder / "pipeline.joblib").read_bytes():
            shutil.rmtree(folder)
            raise ValueError(f"{name}: the pipeline references objects defined in __main__ and could "
                             "not be loaded elsewhere; define them in an importable module.")
        (folder / "schema.json").write_text(json.dumps(
            {"schema": schema_name, "n_features": len(features), "features": list(features)}, indent=2))
        (folder / "config.json").write_text(json.dumps(config, indent=2, default=str))
        (folder / "metrics.json").write_text(json.dumps(metrics, indent=2, default=str))

        idx = self._index()
        entry = idx["models"].setdefault(name, {"active": None, "versions": {}})
        final = metrics.get("final_test") or metrics
        entry["versions"][version] = {
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "schema": schema_name,
            "n_features": len(features),
            "method": config.get("method"),
            "split": config.get("split"),
            "datasets": config.get("datasets"),
            "f1": final.get("f1"),
            "recall": final.get("recall"),
            "false_positive_rate": final.get("false_positive_rate"),
        }
        if activate or entry["active"] is None:
            entry["active"] = version
        self._write_index(idx)
        return version

    def load(self, name: str, version: str | None = None) -> LoadedModel:
        entry = self.models().get(name)
        if entry is None:
            raise KeyError(f"No model named {name!r} in the registry")
        version = version or entry["active"]
        if version not in entry["versions"]:
            raise KeyError(f"{name} has no version {version!r}")
        folder = self.root / name / version
        return LoadedModel(
            name, version, joblib.load(folder / "pipeline.joblib"),
            json.loads((folder / "schema.json").read_text()),
            json.loads((folder / "config.json").read_text()),
            json.loads((folder / "metrics.json").read_text()),
        )

    def metrics(self, name: str, version: str | None = None) -> dict:
        entry = self.models()[name]
        version = version or entry["active"]
        return json.loads((self.root / name / version / "metrics.json").read_text())

    def config(self, name: str, version: str | None = None) -> dict:
        entry = self.models()[name]
        version = version or entry["active"]
        return json.loads((self.root / name / version / "config.json").read_text())

    def set_active(self, name: str, version: str) -> None:
        idx = self._index()
        if version not in idx["models"].get(name, {}).get("versions", {}):
            raise KeyError(f"{name} has no version {version!r}")
        idx["models"][name]["active"] = version
        self._write_index(idx)

    def active(self) -> dict[str, str]:
        return {n: e["active"] for n, e in self.models().items() if e.get("active")}

    # ---- legacy import -----------------------------------------------------------
    def import_legacy(self, artifacts_dir: Path) -> list[str]:
        """Register the v1 threshold baseline (artifacts/threshold_baseline.joblib) as v1-legacy, once.

        The v1 Random Forest / XGBoost / Isolation Forest are not imported: the
        28-feature versions of those models replace them.
        """
        art = Path(artifacts_dir)
        meta_path = art / "metadata.json"
        if not meta_path.exists() or not (art / "scaler.joblib").exists():
            return []
        meta = json.loads(meta_path.read_text())
        selected = meta.get("selected_features") or meta.get("feature_columns")
        all_feats = meta.get("feature_columns") or selected
        legacy_metrics = {}
        if (art / "metrics.json").exists():
            legacy_metrics = json.loads((art / "metrics.json").read_text()).get("models", {})
        scaler = joblib.load(art / "scaler.joblib")
        imported = []
        files = {"ThresholdBaseline": "threshold_baseline.joblib"}
        for name, fname in files.items():
            if not (art / fname).exists():
                continue
            if LEGACY_VERSION in self.models().get(name, {}).get("versions", {}):
                continue
            model = joblib.load(art / fname)
            feats = all_feats if name == "ThresholdBaseline" else selected
            wrapped = LegacyModel(model, scaler, feats, getattr(model, "needs_scaling", False))
            cfg = {"method": "holdout", "split": "stratified", "test_size": 0.2,
                   "datasets": [meta.get("dataset_source")], "note": "trained before schema v2",
                   "sizes": meta.get("sizes"),
                   # CIC exports store TCP flags as 0/1 presence
                   "feature_variants": {"syn_count": "presence-0/1", "ack_count": "presence-0/1"}}
            metrics = {"final_test": legacy_metrics.get(name, {}), "validation_cv": None}
            self.save(name, wrapped, feats, cfg, metrics, version=LEGACY_VERSION,
                      activate=False, schema_name="legacy-14")
            imported.append(name)
        return imported
