"""Model training, methodology (hold-out / 5-fold CV / grouped / time / cross-dataset),
leakage prevention, reproducibility, evaluation metrics and the model registry."""

import json
import shutil
import sys
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos import dataset_preprocessor as dp  # noqa: E402
from ddos import model_trainer as mt  # noqa: E402
from ddos.features import FEATURE_COLUMNS_V2  # noqa: E402
from ddos.model_registry import LEGACY_VERSION, ModelRegistry  # noqa: E402

METRIC_KEYS = {"accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate",
               "roc_auc", "pr_auc", "confusion_matrix", "detection_latency_ms", "throughput_flows_per_s"}


def make_frame(n=1200, seed=0, datasets=("ds-a",), with_meta=False, attack_share=0.4):
    """Canonical-feature flows: attacks have bigger packets and higher rates (overlapping)."""
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < attack_share).astype(int)
    X = pd.DataFrame(rng.lognormal(0, 1, (n, len(FEATURE_COLUMNS_V2))), columns=FEATURE_COLUMNS_V2)
    for c in ("avg_packet_size", "pkt_len_mean", "flow_packets_per_s", "flow_bytes_per_s"):
        X[c] *= np.where(y == 1, 6.0, 1.0)
    X["is_tcp"], X["is_udp"], X["is_icmp"] = (1 - y), y, 0
    fam = np.where(y == 1, rng.choice(["SYN flood", "UDP flood", "Reflection: NTP"], n), "Benign")
    df = X.assign(label_original=np.where(y == 1, "Syn", "Benign"),
                  label_class=np.where(y == 1, dp.DDOS, dp.BENIGN), attack_family=fam,
                  __dataset=rng.choice(list(datasets), n))
    if with_meta:
        df["__timestamp"] = 1.5e9 + rng.permutation(n).astype(float)
        df["__src_ip"] = [f"10.0.{i % 40}.{i % 7}" for i in range(n)]
    return df


def make_data(tcfg=None, **kw):
    tcfg = tcfg or mt.TrainingConfig(datasets=list(kw.get("datasets", ("ds-a",))))
    plan = dp.CombinePlan(dp.INTERSECTION, list(FEATURE_COLUMNS_V2), [], {})
    return mt.build_training_data(make_frame(**kw), plan, tcfg)


@pytest.fixture(scope="module")
def data():
    return make_data()


@pytest.fixture(scope="module")
def full_run(tmp_path_factory, data):
    out = tmp_path_factory.mktemp("art")
    tcfg = mt.TrainingConfig(datasets=["ds-a"])
    bench = mt.run_training(tcfg, data=data, out_dir=out, progress=lambda *a: None)
    return bench, out


# ---------------------------------------------------------------- models + metrics

def test_all_ten_models_plus_ensemble_train_and_report_every_metric(full_run):
    bench, out = full_run
    assert list(bench["models"]) == mt.MODEL_NAMES + [mt.ENSEMBLE]
    assert len(mt.MODEL_NAMES) == 10
    for name, m in bench["models"].items():
        f = m["final_test"]
        assert METRIC_KEYS <= set(f), name
        assert sum(map(sum, f["confusion_matrix"])) == m["test_rows"] == f["n"]
        assert 0.0 <= f["false_negative_rate"] <= 1.0 and f["throughput_flows_per_s"] > 0
        assert len(f["roc_curve"]) <= 101 and len(f["pr_curve"]) <= 101
        assert m["validation_cv"] is None                         # hold-out method
        assert f["f1"] > 0.6, name                                # learns the planted signal
    assert bench["baseline"]["final_test"]["n"] == bench["models"]["XGBoost"]["test_rows"]
    assert (out / "benchmark.json").exists() and list((out / "runs").glob("*.json"))


def test_registry_holds_every_model_with_schema_and_config(full_run, data):
    _, out = full_run
    reg = ModelRegistry(out / "models")
    assert set(reg.active()) == set(mt.MODEL_NAMES + [mt.ENSEMBLE, mt.ATTACK_TYPE])
    for name in mt.MODEL_NAMES + [mt.ENSEMBLE]:
        m = reg.load(name)
        assert m.features == FEATURE_COLUMNS_V2 and m.schema["n_features"] == 28
        assert m.config["method"] == "holdout" and m.config["test_size"] == 0.2
        proba = m.pipeline.predict_proba(data.X.iloc[:5])
        assert proba.shape == (5, 2) and np.allclose(proba.sum(axis=1), 1)


def test_attack_type_model(full_run):
    bench, _ = full_run
    at = bench["attack_type"]
    assert set(at["classes"]) == {"SYN flood", "UDP flood", "Reflection: NTP"}
    assert 0 <= at["accuracy"] <= 1 and len(at["confusion_matrix"]) == 3


# ---------------------------------------------------------------- splits

@pytest.mark.parametrize("ratio", mt.TEST_SIZES)
def test_holdout_ratios_are_stratified(data, ratio):
    sp = mt.Splitter(data, 0)
    tr, te = sp.holdout(mt.ModelSettings(test_size=ratio))
    assert len(te) / len(data.y) == pytest.approx(ratio, abs=0.002)
    assert set(tr).isdisjoint(te) and len(tr) + len(te) == len(data.y)
    assert data.y[te].mean() == pytest.approx(data.y.mean(), abs=0.01)


def test_cv_folds_never_touch_the_holdout(data):
    sp = mt.Splitter(data, 0)
    s = mt.ModelSettings(method="cv5")
    tr, te = sp.holdout(s)
    folds = sp.folds(s)
    assert len(folds) == 5
    val_union = np.concatenate([va for _, va in folds])
    assert sorted(val_union) == sorted(tr)                        # every training row validated once
    for ftr, fva in folds:
        assert set(ftr).isdisjoint(te) and set(fva).isdisjoint(te)
        assert set(ftr).isdisjoint(fva)


def test_cv_method_reports_validation_separately_and_final_on_holdout(data):
    specs = mt.make_specs()
    sp = mt.Splitter(data, 0)
    s = mt.ModelSettings(method="cv5")
    res = mt.train_one(specs["DecisionTree"], data, s, sp, 0)
    v = res.validation
    assert v["folds"] == 5 and len(v["per_fold"]) == 5
    assert set(v["summary"]["f1"]) == {"mean", "std"}
    assert len(v["candidates"]) == len(specs["DecisionTree"].grid)
    assert res.params in specs["DecisionTree"].grid and res.params == v["selected_params"]
    assert "Validation" in v["label"] and "Final test" in res.final_test["label"]
    _, te = sp.holdout(s)
    assert res.final_test["n"] == len(te) and np.array_equal(res.test_idx, te)


def test_grouped_split_keeps_source_ips_apart():
    d = make_data(with_meta=True)
    sp = mt.Splitter(d, 0)
    s = mt.ModelSettings(split="grouped", method="cv5")
    tr, te = sp.holdout(s)
    ips = d.frame["__src_ip"].to_numpy()
    assert set(ips[tr]).isdisjoint(ips[te])
    for ftr, fva in sp.folds(s):
        assert set(ips[ftr]).isdisjoint(ips[fva])


def test_time_split_tests_on_the_latest_flows():
    d = make_data(with_meta=True)
    sp = mt.Splitter(d, 0)
    s = mt.ModelSettings(split="time", method="cv5", test_size=0.25)
    tr, te = sp.holdout(s)
    ts = d.frame["__timestamp"].to_numpy()
    assert ts[tr].max() < ts[te].min()
    for ftr, fva in sp.folds(s):
        assert ts[ftr].max() < ts[fva].min()                      # always validate on the future


def test_cross_dataset_split_tests_on_the_other_dataset():
    tcfg = mt.TrainingConfig(datasets=["ds-a", "ds-b"])
    d = make_data(tcfg, datasets=("ds-a", "ds-b"))
    tr, te = mt.Splitter(d, 0).holdout(mt.ModelSettings(split="cross_dataset", test_dataset="ds-b"))
    ds = d.frame["__dataset"].to_numpy()
    assert set(ds[te]) == {"ds-b"} and set(ds[tr]) == {"ds-a"}


def test_split_without_required_columns_is_refused(data):
    sp = mt.Splitter(data, 0)
    with pytest.raises(ValueError, match="source IP"):
        sp.holdout(mt.ModelSettings(split="grouped"))
    with pytest.raises(ValueError, match="timestamps"):
        sp.holdout(mt.ModelSettings(split="time"))


# ---------------------------------------------------------------- leakage

def test_no_duplicate_row_in_both_train_and_test():
    df = make_frame(600)
    df = pd.concat([df, df.iloc[:200]], ignore_index=True)       # 200 exact duplicates
    plan = dp.CombinePlan(dp.INTERSECTION, list(FEATURE_COLUMNS_V2), [], {})
    d = mt.build_training_data(df, plan, mt.TrainingConfig(datasets=["ds-a"]))
    assert d.info["duplicates_dropped"] == 200
    tr, te = mt.Splitter(d, 0).holdout(mt.ModelSettings())
    key = d.frame[d.features + ["label_class"]].astype(str).agg("|".join, axis=1)
    assert set(key.iloc[tr]).isdisjoint(set(key.iloc[te]))


def test_preprocessing_is_fitted_on_training_rows_only():
    d = make_data()
    X = d.frame[d.features].copy()
    X.iloc[::7, 3] = np.nan                                       # missing values to impute
    d = replace(d, frame=d.frame.assign(**{d.features[3]: X.iloc[:, 3]}))
    sp = mt.Splitter(d, 0)
    s = mt.ModelSettings()
    tr, te = sp.holdout(s)
    res = mt.train_one(mt.make_specs()["LogisticRegression"], d, s, sp, 0)
    imp = res.pipeline.named_steps["impute"]
    train_median = d.X.iloc[tr, 3].median()
    assert imp.statistics_[3] == pytest.approx(train_median)
    assert imp.statistics_[3] != pytest.approx(d.X.iloc[:, 3].median())   # not the full-data median
    expected_mean = mt.log1p_nonneg(imp.transform(d.X.iloc[tr])).mean(axis=0)
    assert np.allclose(res.pipeline.named_steps["scale"].mean_, expected_mean)


def test_isolation_forest_learns_from_benign_training_rows_only(data):
    sp = mt.Splitter(data, 0)
    s = mt.ModelSettings()
    tr, _ = sp.holdout(s)
    res = mt.train_one(mt.make_specs()["IsolationForest"], data, s, sp, 0)
    iso = res.pipeline.named_steps["model"]
    n_benign = int((data.y[tr] == 0).sum())
    assert iso.n_benign_fit_ + iso.n_benign_calibration_ == n_benign
    assert iso.n_benign_calibration_ == int(n_benign * 0.2)
    # Benign test flows are flagged at roughly the rate the 95th percentile implies.
    _, te = sp.holdout(s)
    benign_te = te[data.y[te] == 0]
    flagged = res.pipeline.predict(data.X.iloc[benign_te]).mean()
    assert 0.0 < flagged < 0.15
    # A flow scoring exactly at the threshold gets probability 0.5.
    iso.anomaly_score = lambda X: np.full(len(X), iso.threshold_)
    assert iso.predict_proba(np.zeros((3, 28)))[:, 1] == pytest.approx([0.5] * 3)
    # ... and 0.9 one scale step higher (the 99.5th percentile of normal flows).
    iso.anomaly_score = lambda X: np.full(len(X), iso.threshold_ + iso.scale_)
    assert iso.predict_proba(np.zeros((1, 28)))[0, 1] == pytest.approx(0.9)


# ---------------------------------------------------------------- reproducibility + config

def test_same_seed_same_model(data):
    spec = mt.make_specs()["XGBoost"]
    a = mt.train_one(spec, data, mt.ModelSettings(), mt.Splitter(data, 7), 7)
    b = mt.train_one(spec, data, mt.ModelSettings(), mt.Splitter(data, 7), 7)
    assert np.array_equal(a.test_idx, b.test_idx)
    assert np.allclose(a.pipeline.predict_proba(data.X), b.pipeline.predict_proba(data.X))


def test_per_model_settings_and_enforce_identical():
    cfg = mt.TrainingConfig.from_dict({
        "datasets": ["ds-a"], "enforce_identical": False,
        "default": {"method": "holdout", "test_size": 0.2},
        "per_model": {"DecisionTree": {"method": "cv5"}, "NaiveBayes": {"test_size": 0.3}},
    })
    assert cfg.settings_for("DecisionTree").method == "cv5"
    assert cfg.settings_for("NaiveBayes").test_size == 0.3 and cfg.settings_for("NaiveBayes").method == "holdout"
    assert cfg.settings_for("SVM") == cfg.default
    cfg.enforce_identical = True
    assert all(cfg.settings_for(m) == cfg.default for m in ("DecisionTree", "NaiveBayes"))


@pytest.mark.parametrize("bad, msg", [
    ({"default": {"method": "loo"}}, "method"),
    ({"default": {"test_size": 0.5}}, "test_size"),
    ({"default": {"split": "cross_dataset"}}, "cross_dataset"),
    ({"models": ["XGBoost", "Prophet"]}, "Unknown model"),
    ({"target": "everything"}, "target"),
])
def test_config_validation(bad, msg):
    with pytest.raises(ValueError, match=msg):
        mt.TrainingConfig.from_dict({"datasets": ["ds-a"], **bad})


def test_training_yaml_in_repo_is_valid():
    cfg = mt.TrainingConfig.from_yaml(ROOT / "config" / "training.yaml")
    assert cfg.models == mt.MODEL_NAMES + [mt.ENSEMBLE]


def test_threshold_baseline_rules():
    rules = mt.ThresholdRules(features=FEATURE_COLUMNS_V2)
    X = pd.DataFrame([dict.fromkeys(FEATURE_COLUMNS_V2, 0.0)] * 2)
    X.loc[1, "flow_packets_per_s"] = 20_000
    assert rules.decision_rule(X).tolist() == [0, 1]
    assert rules.predict_proba(X)[1, 1] == pytest.approx(1 / 3)


# ---------------------------------------------------------------- registry

def test_registry_versions_and_activation(tmp_path, data):
    reg = ModelRegistry(tmp_path / "models")
    spec = mt.make_specs()["DecisionTree"]
    res = mt.train_one(spec, data, mt.ModelSettings(), mt.Splitter(data, 0), 0)
    v2 = reg.save("DecisionTree", res.pipeline, data.features, {"method": "holdout"}, {"final_test": res.final_test})
    v3 = reg.save("DecisionTree", res.pipeline, data.features, {"method": "cv5"}, {"final_test": res.final_test},
                  activate=False)
    assert (v2, v3) == ("v2", "v3") and reg.active()["DecisionTree"] == "v2"
    reg.set_active("DecisionTree", "v3")
    assert reg.load("DecisionTree").version == "v3"
    with pytest.raises(KeyError):
        reg.set_active("DecisionTree", "v9")
    with pytest.raises(ValueError):
        reg.save("../evil", res.pipeline, data.features, {}, {})


LEGACY = ROOT / "artifacts"


@pytest.mark.skipif(not (LEGACY / "metadata.json").exists() or not (LEGACY / "threshold_baseline.joblib").exists(),
                    reason="pre-v2 artifacts not present")
def test_only_the_v1_threshold_baseline_is_imported(tmp_path):
    art = tmp_path / "art"
    art.mkdir()
    for f in ("metadata.json", "metrics.json", "scaler.joblib", "random_forest.joblib", "xgboost.joblib",
              "isolation_forest.joblib", "threshold_baseline.joblib"):
        if (LEGACY / f).exists():
            shutil.copy(LEGACY / f, art / f)
    reg = ModelRegistry(art / "models")
    imported = reg.import_legacy(art)
    assert imported == ["ThresholdBaseline"] and reg.import_legacy(art) == []   # idempotent
    assert set(reg.models()) == {"ThresholdBaseline"}                          # no v1 RF / XGBoost / IF
    m = reg.load("ThresholdBaseline", LEGACY_VERSION)
    assert m.schema["schema"] == "legacy-14"
    legacy_f1 = json.loads((art / "metrics.json").read_text())["models"]["ThresholdBaseline"]["f1"]
    assert m.metrics["final_test"]["f1"] == legacy_f1
    row = pd.DataFrame([dict.fromkeys(m.features, 1.0)])
    assert m.pipeline.predict_proba(row).shape == (1, 2)


# ---------------------------------------------------------------- real data

SAMPLE = ROOT / "data" / "raw" / "cicddos2019_sample.csv"


@pytest.mark.skipif(not SAMPLE.exists(), reason="CIC-DDoS2019 sample not present")
def test_real_data_xgboost(tmp_path):
    tcfg = mt.TrainingConfig(datasets=["cicddos2019-sample"], max_rows_per_dataset=8_000,
                             min_rows_per_label=50, models=["XGBoost"])
    from ddos.config import load_config
    cfg = load_config()
    data = mt.prepare_data(tcfg, cfg)
    assert data.features == FEATURE_COLUMNS_V2
    bench = mt.run_training(tcfg, data=data, out_dir=tmp_path, progress=lambda *a: None)
    assert bench["models"]["XGBoost"]["final_test"]["f1"] > 0.99
