"""Train and benchmark the 10 detection models, an ensemble and an attack-type model.

Methodology (per model, from config/training.yaml):

  1. An independent HOLD-OUT test set is cut first: stratified 80:20 / 75:25 /
     70:30, or grouped by source IP / time-ordered when the data has those
     columns, or a whole other dataset (cross-dataset). Nothing touches it until
     the final evaluation.
  2. method "holdout": fit on the training part with default parameters.
     method "cv5":     stratified 5-fold CV *inside the training part* selects
                       the parameters (and Isolation Forest's threshold
                       percentile); reported as "Validation (5-fold CV) mean ± std".
  3. Refit on the whole training part, evaluate ONCE on the hold-out:
     reported as "Final test".

Each model is one sklearn Pipeline: median imputer -> (log1p + standard scaler
for SVM, KNN, Logistic Regression, Naive Bayes, Isolation Forest) -> model.
Every step is fitted on training rows only and saved with the model.

Run:  python -m ddos.model_trainer [--models XGBoost,SVM] [--method cv5] ...
"""

from __future__ import annotations

import argparse
import json
import time
import uuid
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import numpy as np
import pandas as pd
import yaml
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import (
    GroupShuffleSplit,
    StratifiedGroupKFold,
    StratifiedKFold,
    TimeSeriesSplit,
    train_test_split,
)
from sklearn.naive_bayes import GaussianNB
from sklearn.neighbors import KNeighborsClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from . import dataset_loader as dl
from . import dataset_preprocessor as dp
from . import model_evaluator as ev
from .config import load_config
from .estimators import BenignIsolationForest, SoftVoteEnsemble, ThresholdRules, log1p_nonneg  # noqa: F401
from .model_registry import ModelRegistry

MODEL_NAMES = ["XGBoost", "RandomForest", "LightGBM", "CatBoost", "DecisionTree",
               "SVM", "KNN", "LogisticRegression", "NaiveBayes", "IsolationForest"]
ENSEMBLE = "Ensemble"
ENSEMBLE_MEMBERS = ["XGBoost", "RandomForest", "LightGBM"]
ATTACK_TYPE = "AttackType"
BASELINE = "ThresholdBaseline"

METHODS = ("holdout", "cv5")
SPLITS = ("stratified", "grouped", "time", "cross_dataset")
TEST_SIZES = (0.20, 0.25, 0.30)
TARGETS = ("ddos_vs_benign", "attack_vs_benign")
N_FOLDS = 5
RARE_FAMILY_MIN = 30          # attack families rarer than this in training -> "Other (rare)"


# ---------------------------------------------------------------------------
# Model specifications
# ---------------------------------------------------------------------------

@dataclass
class ModelSpec:
    name: str
    build: Callable[[dict, dict], object]       # (params, ctx) -> estimator
    grid: list[dict]                            # grid[0] = default parameters
    scale: bool = False
    max_train_rows: int | None = None
    kind: str = "supervised"                    # supervised | anomaly | ensemble


def _xgb(p, c):
    from xgboost import XGBClassifier
    return XGBClassifier(n_estimators=p["n_estimators"], max_depth=p["max_depth"], learning_rate=0.1,
                         subsample=0.9, colsample_bytree=0.9, tree_method="hist", eval_metric="logloss",
                         scale_pos_weight=c["pos_weight"], n_jobs=-1, random_state=c["seed"])


def _lgbm(p, c):
    from lightgbm import LGBMClassifier
    return LGBMClassifier(n_estimators=300, num_leaves=p["num_leaves"], learning_rate=0.1,
                          class_weight="balanced", n_jobs=-1, random_state=c["seed"], verbose=-1)


def _catboost(p, c):
    from catboost import CatBoostClassifier
    return CatBoostClassifier(iterations=300, depth=p["depth"], learning_rate=0.1,
                              auto_class_weights="Balanced", random_seed=c["seed"], verbose=0,
                              thread_count=-1, allow_writing_files=False)


def make_specs(svm_max_train_rows: int = 20_000) -> dict[str, ModelSpec]:
    specs = {
        "XGBoost": ModelSpec("XGBoost", _xgb, [{"n_estimators": 300, "max_depth": 6},
                                               {"n_estimators": 300, "max_depth": 4}]),
        "RandomForest": ModelSpec("RandomForest", lambda p, c: RandomForestClassifier(
            n_estimators=200, max_depth=p["max_depth"], min_samples_leaf=2, class_weight="balanced",
            n_jobs=-1, random_state=c["seed"]), [{"max_depth": None}, {"max_depth": 20}]),
        "LightGBM": ModelSpec("LightGBM", _lgbm, [{"num_leaves": 31}, {"num_leaves": 63}]),
        "CatBoost": ModelSpec("CatBoost", _catboost, [{"depth": 6}, {"depth": 4}]),
        "DecisionTree": ModelSpec("DecisionTree", lambda p, c: DecisionTreeClassifier(
            max_depth=p["max_depth"], min_samples_leaf=2, class_weight="balanced",
            random_state=c["seed"]), [{"max_depth": None}, {"max_depth": 12}]),
        "SVM": ModelSpec("SVM", lambda p, c: CalibratedClassifierCV(
            SVC(kernel="rbf", C=p["C"], gamma="scale", class_weight="balanced"),
            method="sigmoid", cv=3, ensemble=False), [{"C": 10.0}, {"C": 1.0}],
            scale=True, max_train_rows=svm_max_train_rows),
        "KNN": ModelSpec("KNN", lambda p, c: KNeighborsClassifier(
            n_neighbors=p["n_neighbors"], weights="distance", n_jobs=-1),
            [{"n_neighbors": 5}, {"n_neighbors": 15}], scale=True),
        "LogisticRegression": ModelSpec("LogisticRegression", lambda p, c: LogisticRegression(
            C=p["C"], max_iter=3000, class_weight="balanced", random_state=c["seed"]),
            [{"C": 1.0}, {"C": 0.1}], scale=True),
        "NaiveBayes": ModelSpec("NaiveBayes", lambda p, c: GaussianNB(var_smoothing=p["var_smoothing"]),
                                [{"var_smoothing": 1e-9}, {"var_smoothing": 1e-6}], scale=True),
        "IsolationForest": ModelSpec("IsolationForest", lambda p, c: BenignIsolationForest(
            percentile=p["percentile"], random_state=c["seed"]),
            [{"percentile": 95.0}, {"percentile": 97.5}, {"percentile": 99.0}], scale=True, kind="anomaly"),
    }
    specs[ENSEMBLE] = ModelSpec(ENSEMBLE, lambda p, c: SoftVoteEnsemble(
        [(m, build_pipeline(specs[m], specs[m].grid[0], c)) for m in ENSEMBLE_MEMBERS]),
        [{"members": ENSEMBLE_MEMBERS}], kind="ensemble")
    return specs


def build_pipeline(spec: ModelSpec, params: dict, ctx: dict) -> Pipeline:
    steps = [("impute", SimpleImputer(strategy="median", keep_empty_features=True))]
    if spec.scale:
        steps += [("log1p", FunctionTransformer(log1p_nonneg, feature_names_out="one-to-one")),
                  ("scale", StandardScaler())]
    steps.append(("model", spec.build(params, ctx)))
    return Pipeline(steps)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class ModelSettings:
    method: str = "holdout"            # holdout | cv5
    test_size: float = 0.20            # 0.20 | 0.25 | 0.30
    split: str = "stratified"          # stratified | grouped | time | cross_dataset
    test_dataset: str | None = None    # for cross_dataset

    def key(self) -> tuple:
        return (self.split, round(self.test_size, 4), self.test_dataset)


@dataclass
class TrainingConfig:
    datasets: list[str] = field(default_factory=lambda: ["cicddos2019-sample"])
    combine_strategy: str = dp.INTERSECTION
    target: str = "ddos_vs_benign"
    max_rows_per_dataset: int | None = 150_000
    min_rows_per_label: int = 2_000
    min_packets: int = 2
    drop_duplicates: bool = True
    random_state: int = 42
    enforce_identical: bool = True     # same hold-out, same folds, same method for every model
    activate_new: bool = True
    svm_max_train_rows: int = 20_000
    field_check: bool = False          # also score the new models on the bundled PCAPs (ddos.field_eval)
    models: list[str] = field(default_factory=lambda: MODEL_NAMES + [ENSEMBLE])
    default: ModelSettings = field(default_factory=ModelSettings)
    per_model: dict[str, ModelSettings] = field(default_factory=dict)

    def settings_for(self, name: str) -> ModelSettings:
        if self.enforce_identical or name not in self.per_model:
            return self.default
        return self.per_model[name]

    def validate(self) -> None:
        if self.target not in TARGETS:
            raise ValueError(f"target must be one of {TARGETS}")
        unknown = [m for m in self.models if m not in MODEL_NAMES + [ENSEMBLE]]
        if unknown:
            raise ValueError(f"Unknown model(s): {unknown}. Choose from {MODEL_NAMES + [ENSEMBLE]}")
        for name, s in [("default", self.default), *self.per_model.items()]:
            if s.method not in METHODS:
                raise ValueError(f"{name}: method must be one of {METHODS}")
            if s.split not in SPLITS:
                raise ValueError(f"{name}: split must be one of {SPLITS}")
            if s.split != "cross_dataset" and not any(abs(s.test_size - t) < 1e-9 for t in TEST_SIZES):
                raise ValueError(f"{name}: test_size must be one of {TEST_SIZES}")
            if s.split == "cross_dataset" and s.test_dataset not in self.datasets:
                raise ValueError(f"{name}: cross_dataset needs test_dataset to be one of the selected datasets")

    @classmethod
    def from_dict(cls, d: dict) -> "TrainingConfig":
        d = dict(d or {})
        default = ModelSettings(**(d.pop("default", None) or {}))
        per = {k: replace(default, **(v or {})) for k, v in (d.pop("per_model", None) or {}).items()}
        cfg = cls(**d, default=default, per_model=per)
        cfg.validate()
        return cfg

    @classmethod
    def from_yaml(cls, path: Path) -> "TrainingConfig":
        return cls.from_dict(yaml.safe_load(Path(path).read_text()) or {})

    def to_dict(self) -> dict:
        d = asdict(self)
        return d


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

@dataclass
class TrainingData:
    frame: pd.DataFrame            # features + label columns + __dataset / meta
    features: list[str]
    y: np.ndarray                  # 1 = attack
    plan: dp.CombinePlan
    info: dict

    @property
    def X(self) -> pd.DataFrame:
        return self.frame[self.features]

    @property
    def families(self) -> pd.Series:
        return self.frame["attack_family"]


def build_training_data(df: pd.DataFrame, plan: dp.CombinePlan, tcfg: TrainingConfig,
                        profiles: dict | None = None) -> TrainingData:
    keep = {dp.BENIGN, dp.DDOS} if tcfg.target == "ddos_vs_benign" else {dp.BENIGN, dp.DDOS, dp.DOS, dp.OTHER}
    excluded = df.loc[~df["label_class"].isin(keep), "label_class"].value_counts().to_dict()
    df = df[df["label_class"].isin(keep)]
    features = plan.features + plan.indicators
    before = len(df)
    if tcfg.drop_duplicates:
        df = df.drop_duplicates(subset=features + ["label_class"])
    df = df.reset_index(drop=True)
    y = (df["label_class"] != dp.BENIGN).astype(int).to_numpy()
    info = {
        "datasets": sorted(df["__dataset"].unique().tolist()),
        "target": tcfg.target,
        "rows": int(len(df)),
        "duplicates_dropped": int(before - len(df)),
        "excluded_classes": {str(k): int(v) for k, v in excluded.items()},
        "class_counts": df["label_class"].value_counts().to_dict(),
        "attack_fraction": float(y.mean()) if len(y) else 0.0,
        "rows_per_dataset": df["__dataset"].value_counts().to_dict(),
        "n_features": len(features),
        "features": features,
        "combine": plan.to_dict(),
        "has_timestamp": bool("__timestamp" in df and df["__timestamp"].notna().any()),
        "has_ip_addresses": bool("__src_ip" in df and df["__src_ip"].notna().any()),
    }
    if profiles:
        info["profiles"] = {k: {"rows": p.get("rows"), "family": p.get("family")} for k, p in profiles.items()}
    return TrainingData(df, features, y, plan, info)


def prepare_data(tcfg: TrainingConfig, cfg=None) -> TrainingData:
    cfg = cfg or load_config()
    raw, cache = cfg.paths.data_raw, cfg.paths.data_processed / "profiles"
    adapted, profiles = {}, {}
    for ds in tcfg.datasets:
        entry = dl.get_entry(raw, ds)
        if entry is None:
            avail = [e.id for e in dl.discover(raw)]
            raise ValueError(f"Dataset {ds!r} not found in {raw}. Available: {avail}")
        a, p = dl.load_profiled(entry, cache, tcfg.max_rows_per_dataset, tcfg.random_state,
                                tcfg.min_rows_per_label)
        adapted[ds], profiles[ds] = a, p
    df, plan = dp.combine(adapted, tcfg.combine_strategy, tcfg.min_packets)
    return build_training_data(df, plan, tcfg, profiles)


# ---------------------------------------------------------------------------
# Splits
# ---------------------------------------------------------------------------

class Splitter:
    """Computes (and caches) hold-out splits and CV folds, so models that share
    settings share exactly the same rows."""

    def __init__(self, data: TrainingData, seed: int):
        self.data, self.seed = data, seed
        self._holdout: dict[tuple, tuple[np.ndarray, np.ndarray]] = {}
        self._folds: dict[tuple, list[tuple[np.ndarray, np.ndarray]]] = {}

    def holdout(self, s: ModelSettings) -> tuple[np.ndarray, np.ndarray]:
        if s.key() not in self._holdout:
            self._holdout[s.key()] = self._make_holdout(s)
        return self._holdout[s.key()]

    def _make_holdout(self, s: ModelSettings):
        f, y = self.data.frame, self.data.y
        idx = np.arange(len(y))
        if s.split == "stratified":
            tr, te = train_test_split(idx, test_size=s.test_size, stratify=y, random_state=self.seed)
        elif s.split == "grouped":
            groups = self._column("__src_ip", "grouped split needs source IP addresses")
            gss = GroupShuffleSplit(n_splits=1, test_size=s.test_size, random_state=self.seed)
            tr, te = next(gss.split(idx, y, groups))
        elif s.split == "time":
            ts = self._column("__timestamp", "time-based split needs timestamps").astype(float)
            order = np.argsort(ts, kind="stable")
            cut = int(round(len(order) * (1 - s.test_size)))
            tr, te = order[:cut], order[cut:]
        else:   # cross_dataset
            ds = f["__dataset"].to_numpy()
            if s.test_dataset not in set(ds) or len(set(ds)) < 2:
                raise ValueError("cross_dataset needs at least two datasets, one of them the test dataset")
            te, tr = idx[ds == s.test_dataset], idx[ds != s.test_dataset]
        if len(np.unique(y[tr])) < 2:
            raise ValueError("The training part needs both benign and attack flows.")
        return np.sort(tr), np.sort(te)

    def _column(self, col: str, msg: str) -> np.ndarray:
        f = self.data.frame
        if col not in f or f[col].isna().any():
            raise ValueError(f"{msg}; the selected dataset(s) do not have them for every row.")
        return f[col].to_numpy()

    def folds(self, s: ModelSettings) -> list[tuple[np.ndarray, np.ndarray]]:
        """5 folds over the TRAINING part only (absolute row indices)."""
        if s.key() not in self._folds:
            tr, _ = self.holdout(s)
            y_tr = self.data.y[tr]
            if s.split == "grouped":
                groups = self.data.frame["__src_ip"].to_numpy()[tr]
                it = StratifiedGroupKFold(N_FOLDS, shuffle=True, random_state=self.seed).split(tr, y_tr, groups)
            elif s.split == "time":
                ts = self.data.frame["__timestamp"].to_numpy(dtype=float)[tr]
                order = np.argsort(ts, kind="stable")
                tr = tr[order]
                it = TimeSeriesSplit(N_FOLDS).split(tr)
            else:
                it = StratifiedKFold(N_FOLDS, shuffle=True, random_state=self.seed).split(tr, y_tr)
            self._folds[s.key()] = [(tr[a], tr[b]) for a, b in it]
        return self._folds[s.key()]


# ---------------------------------------------------------------------------
# Training
# ---------------------------------------------------------------------------

@dataclass
class ModelResult:
    name: str
    pipeline: object
    settings: ModelSettings
    params: dict
    validation: dict | None
    final_test: dict
    train_rows: int
    trained_on_rows: int
    test_rows: int
    seconds: float
    importance: dict | None
    train_idx: np.ndarray = field(repr=False)
    test_idx: np.ndarray = field(repr=False)
    fold_idx: list = field(default_factory=list, repr=False)


def _ctx(y, seed) -> dict:
    y = np.asarray(y)
    return {"seed": seed, "pos_weight": float((y == 0).sum() / max((y == 1).sum(), 1))}


def _fit(spec: ModelSpec, params: dict, X: pd.DataFrame, y: np.ndarray, seed: int):
    n_used = len(y)
    if spec.max_train_rows and len(y) > spec.max_train_rows:
        keep, _ = train_test_split(np.arange(len(y)), train_size=spec.max_train_rows,
                                   stratify=y, random_state=seed)
        X, y, n_used = X.iloc[np.sort(keep)], y[np.sort(keep)], spec.max_train_rows
    pipe = build_pipeline(spec, params, _ctx(y, seed))
    pipe.fit(X, y)
    return pipe, n_used


def feature_importance(pipe, features: list[str]) -> dict | None:
    model = pipe.named_steps["model"] if hasattr(pipe, "named_steps") else pipe
    vals = None
    if hasattr(model, "feature_importances_"):
        vals = np.asarray(model.feature_importances_, dtype=float)
    elif hasattr(model, "coef_"):
        vals = np.abs(np.ravel(model.coef_))
    if vals is None or len(vals) != len(features) or not np.isfinite(vals).all() or vals.sum() <= 0:
        return None
    vals = vals / vals.sum()
    return {f: round(float(v), 6) for f, v in sorted(zip(features, vals), key=lambda t: -t[1])}


def train_one(spec: ModelSpec, data: TrainingData, s: ModelSettings, splitter: Splitter,
              seed: int) -> ModelResult:
    tr, te = splitter.holdout(s)
    X, y = data.X, data.y
    t0 = time.time()
    validation, folds = None, []
    params = spec.grid[0]
    if s.method == "cv5":
        folds = splitter.folds(s)
        tried = []
        for p in spec.grid:
            fm = []
            for ftr, fva in folds:
                pipe, _ = _fit(spec, p, X.iloc[ftr], y[ftr], seed)
                sc = ev.scores_of(pipe, X.iloc[fva])
                fm.append(ev.classification_metrics(y[fva], (sc >= 0.5).astype(int), sc))
            tried.append({"params": p, "summary": ev.summarise_folds(fm),
                          "folds": [{k: m[k] for k in ev.SUMMARY_KEYS} for m in fm]})
        best = max(tried, key=lambda r: r["summary"]["f1"]["mean"])
        params = best["params"]
        validation = {
            "label": "Validation (5-fold CV on the training part)",
            "folds": N_FOLDS,
            "selected_params": params,
            "summary": best["summary"],
            "per_fold": best["folds"],
            "candidates": [{"params": r["params"], "f1_mean": r["summary"]["f1"]["mean"],
                            "f1_std": r["summary"]["f1"]["std"]} for r in tried],
        }
    pipe, n_used = _fit(spec, params, X.iloc[tr], y[tr], seed)
    seconds = time.time() - t0
    final = ev.evaluate(pipe, X.iloc[te], y[te], data.families.iloc[te])
    final["label"] = "Final test (hold-out, never used for training or selection)"
    return ModelResult(spec.name, pipe, s, params, validation, final, len(tr), n_used, len(te),
                       round(seconds, 2), feature_importance(pipe, data.features), tr, te, folds)


def train_attack_type(data: TrainingData, s: ModelSettings, splitter: Splitter, seed: int) -> dict:
    """Multi-class Random Forest naming the attack family of attack flows."""
    tr, te = splitter.holdout(s)
    y, fam = data.y, data.families.astype(str).to_numpy()
    tr_a, te_a = tr[y[tr] == 1], te[y[te] == 1]
    counts = pd.Series(fam[tr_a]).value_counts()
    rare = set(counts[counts < RARE_FAMILY_MIN].index)
    labels = np.where(np.isin(fam, list(rare)), "Other (rare)", fam)
    if len(np.unique(labels[tr_a])) < 2:
        return {"skipped": "fewer than two attack families in the training part"}
    pipe = Pipeline([("impute", SimpleImputer(strategy="median", keep_empty_features=True)),
                     ("model", RandomForestClassifier(n_estimators=200, min_samples_leaf=2,
                                                      class_weight="balanced", n_jobs=-1,
                                                      random_state=seed))])
    pipe.fit(data.X.iloc[tr_a], labels[tr_a])
    pred = pipe.predict(data.X.iloc[te_a])
    from sklearn.metrics import accuracy_score, confusion_matrix, f1_score
    classes = sorted(set(labels[tr_a]) | set(labels[te_a]))
    per = {c: {"recall": float((pred[labels[te_a] == c] == c).mean()) if (labels[te_a] == c).any() else None,
               "n": int((labels[te_a] == c).sum())} for c in classes}
    return {
        "pipeline": pipe,
        "metrics": {"accuracy": float(accuracy_score(labels[te_a], pred)),
                    "macro_f1": float(f1_score(labels[te_a], pred, average="macro", zero_division=0)),
                    "per_family": per, "classes": classes,
                    "confusion_matrix": confusion_matrix(labels[te_a], pred, labels=classes).tolist(),
                    "rare_grouped": sorted(rare), "train_rows": int(len(tr_a)), "test_rows": int(len(te_a))},
    }


def run_training(tcfg: TrainingConfig, data: TrainingData | None = None, cfg=None,
                 registry: ModelRegistry | None = None, out_dir: Path | None = None,
                 progress: Callable[[str, str], None] | None = None) -> dict:
    """Train every configured model, benchmark it and register it. Returns the benchmark."""
    tcfg.validate()
    cfg = cfg or load_config()
    say = progress or (lambda name, msg: print(f"[train] {name}: {msg}"))
    if data is None:
        say("data", f"loading {', '.join(tcfg.datasets)}")
        data = prepare_data(tcfg, cfg)
    say("data", f"{data.info['rows']:,} flows, {len(data.features)} features, "
                f"attack fraction {data.info['attack_fraction']:.2%}")
    out_dir = Path(out_dir or cfg.paths.artifacts)
    registry = registry or ModelRegistry(out_dir / "models")
    imported = registry.import_legacy(out_dir)
    if imported:
        say("registry", f"imported pre-v2 models as v1-legacy: {imported}")

    specs = make_specs(tcfg.svm_max_train_rows)
    splitter = Splitter(data, tcfg.random_state)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4]
    common = {"run_id": run_id, "datasets": tcfg.datasets, "combine_strategy": tcfg.combine_strategy,
              "target": tcfg.target, "random_state": tcfg.random_state, "features": data.features,
              "feature_variants": data.plan.variants, "enforce_identical": tcfg.enforce_identical}
    bench = {"run_id": run_id, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "data": data.info, "config": tcfg.to_dict(), "models": {}}

    for name in tcfg.models:
        s = tcfg.settings_for(name)
        say(name, f"{s.method}, {s.split} split" + ("" if s.split == "cross_dataset"
                                                     else f", test {int(s.test_size * 100)}%"))
        res = train_one(specs[name], data, s, splitter, tcfg.random_state)
        config = {**common, **asdict(s), "params": res.params, "train_rows": res.train_rows,
                  "trained_on_rows": res.trained_on_rows, "test_rows": res.test_rows,
                  "kind": specs[name].kind, "train_seconds": res.seconds}
        metrics = {"validation_cv": res.validation, "final_test": res.final_test,
                   "feature_importance": res.importance}
        version = registry.save(name, res.pipeline, data.features, config, metrics,
                                activate=tcfg.activate_new)
        bench["models"][name] = {"version": version, **config, **metrics}
        f = res.final_test
        say(name, f"done in {res.seconds:.1f}s -> F1 {f['f1']:.4f}, recall {f['recall']:.4f}, "
                  f"FPR {f['false_positive_rate']:.4%}")

    s = tcfg.default
    tr, te = splitter.holdout(s)
    base = ThresholdRules(features=data.features).fit(data.X.iloc[tr], data.y[tr])
    bench["baseline"] = {"name": BASELINE, **asdict(s),
                         "final_test": ev.evaluate(base, data.X.iloc[te], data.y[te], data.families.iloc[te])}
    say(BASELINE, f"F1 {bench['baseline']['final_test']['f1']:.4f}")

    at = train_attack_type(data, s, splitter, tcfg.random_state)
    if "pipeline" in at:
        v = registry.save(ATTACK_TYPE, at["pipeline"], data.features, {**common, **asdict(s), "kind": "multiclass"},
                          {"final_test": at["metrics"]}, activate=tcfg.activate_new)
        bench["attack_type"] = {"version": v, **at["metrics"]}
        say(ATTACK_TYPE, f"accuracy {at['metrics']['accuracy']:.4f}, macro F1 {at['metrics']['macro_f1']:.4f}")
    else:
        bench["attack_type"] = at

    if tcfg.field_check:
        say("field check", "scoring the new models on the bundled packet captures")
        bench["field_check"] = field_check(registry, bench, cfg, out_dir)
        if bench["field_check"].get("available"):
            for name, r in bench["field_check"]["models"].items():
                s_ = r["summary"]
                say("field check", f"{name}: lab floods caught {s_['lab_detection_rate']:.1%}, "
                                   f"false alarms on benign captures {s_['benign_false_alarm_rate']:.1%}")
        else:
            say("field check", f"skipped: {bench['field_check']['reason']}")

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "runs").mkdir(exist_ok=True)
    bench["activated"] = tcfg.activate_new
    if tcfg.activate_new:
        save_holdout_pool(data, te, out_dir, run_id)
    text = json.dumps(bench, indent=2, default=_json_default)
    (out_dir / "runs" / f"{run_id}.json").write_text(text)
    if tcfg.activate_new:
        # benchmark.json always describes the ACTIVE models; every run is kept in runs/.
        (out_dir / "benchmark.json").write_text(text)
    return bench


def field_check(registry: ModelRegistry, bench: dict, cfg, out_dir: Path) -> dict:
    """Score the just-trained versions on the bundled PCAPs (see ddos.field_eval)."""
    from .field_eval import evaluate_models
    from .predictor import Predictor

    pred = Predictor(out_dir)
    pred.registry = registry
    ids = {f"{name}@{m['version']}": name for name, m in bench["models"].items()}
    try:
        res = evaluate_models(pred, list(ids), cfg.paths.data_raw.parent / "pcaps",
                              cfg.paths.data_processed / "field_flows")
    except Exception as e:                     # a broken capture must not fail a training run
        return {"available": False, "reason": f"{type(e).__name__}: {e}"}
    if res.get("available"):
        res["models"] = {ids[k]: v for k, v in res["models"].items()}
    return res


HOLDOUT_POOL = "holdout_flows.joblib"
POOL_COLUMNS = ["label_original", "label_class", "attack_family", "__dataset"]


def save_holdout_pool(data: TrainingData, test_idx: np.ndarray, out_dir: Path, run_id: str) -> Path:
    """Keep the default hold-out flows: the demo replays flows the active models never saw."""
    import joblib

    cols = data.features + [c for c in POOL_COLUMNS if c in data.frame]
    pool = {"run_id": run_id, "features": data.features,
            "frame": data.frame.iloc[test_idx][cols].reset_index(drop=True)}
    path = Path(out_dir) / HOLDOUT_POOL
    joblib.dump(pool, path)
    return path


def _json_default(o):
    if isinstance(o, (np.integer,)):
        return int(o)
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, np.ndarray):
        return o.tolist()
    return str(o)


def print_report(bench: dict) -> None:
    cv = {n: {k: v["mean"] for k, v in m["validation_cv"]["summary"].items()}
          for n, m in bench["models"].items() if m.get("validation_cv")}
    if cv:
        print("\nValidation (5-fold CV on the training part — used for model selection):")
        print(ev.format_table(cv, keys=("accuracy", "precision", "recall", "f1", "false_positive_rate", "roc_auc")))
    rows = {n: m["final_test"] for n, m in bench["models"].items()}
    rows[BASELINE + " (ref)"] = bench["baseline"]["final_test"]
    d = bench["data"]
    print(f"\nFinal test (hold-out, {next(iter(rows.values()))['n']:,} flows never used for training):")
    print(ev.format_table(rows))
    at = bench.get("attack_type", {})
    if "accuracy" in at:
        print(f"\nAttack-type model: accuracy {at['accuracy']:.4f}, macro F1 {at['macro_f1']:.4f} "
              f"over {len(at['classes'])} families")
    print(f"\nData: {d['rows']:,} flows from {', '.join(d['datasets'])}; {d['n_features']} features; "
          f"{d['duplicates_dropped']:,} duplicates dropped")


def main() -> None:
    ap = argparse.ArgumentParser(description="Train and benchmark the DDoS models.")
    ap.add_argument("--config", default="config/training.yaml")
    ap.add_argument("--models", help="comma-separated subset, e.g. XGBoost,SVM")
    ap.add_argument("--datasets", help="comma-separated dataset ids from data/raw")
    ap.add_argument("--method", choices=METHODS)
    ap.add_argument("--test-size", type=float, choices=TEST_SIZES)
    ap.add_argument("--split", choices=SPLITS)
    ap.add_argument("--test-dataset")
    ap.add_argument("--no-activate", action="store_true", help="keep the current active versions")
    ap.add_argument("--report", action="store_true", help="print the benchmark of the active models")
    args = ap.parse_args()

    if args.report:
        path = load_config().paths.artifacts / "benchmark.json"
        if not path.exists():
            raise SystemExit("No benchmark yet: run `make train-all` first.")
        print_report(json.loads(path.read_text()))
        return

    path = Path(args.config)
    tcfg = TrainingConfig.from_yaml(path) if path.exists() else TrainingConfig()
    if args.models:
        tcfg.models = [m.strip() for m in args.models.split(",") if m.strip()]
    if args.datasets:
        tcfg.datasets = [d.strip() for d in args.datasets.split(",") if d.strip()]
    overrides = {k: v for k, v in {"method": args.method, "test_size": args.test_size,
                                   "split": args.split, "test_dataset": args.test_dataset}.items() if v is not None}
    if overrides:
        tcfg.default = replace(tcfg.default, **overrides)
        tcfg.per_model = {k: replace(v, **overrides) for k, v in tcfg.per_model.items()}
    if args.no_activate:
        tcfg.activate_new = False
    bench = run_training(tcfg)
    print_report(bench)


if __name__ == "__main__":
    main()
