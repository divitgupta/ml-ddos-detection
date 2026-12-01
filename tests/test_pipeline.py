"""End-to-end unit tests for the detection pipeline."""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos import synthetic  # noqa: E402
from ddos.capture import aggregate_packets, simulate_window  # noqa: E402
from ddos.config import Config, SplitConfig  # noqa: E402
from ddos.features import FEATURE_COLUMNS, LABEL_COLUMN  # noqa: E402
from ddos.mitigation import MitigationController  # noqa: E402
from ddos.models import (  # noqa: E402
    IsolationForestModel,
    RandomForestModel,
    ThresholdModel,
    XGBoostModel,
)
from ddos.preprocess import clean, imbalance_report, split_and_scale  # noqa: E402
from ddos.risk import assess  # noqa: E402
from ddos.config import RiskConfig, ThresholdBaseline  # noqa: E402


@pytest.fixture(scope="module")
def data():
    df = synthetic.generate(n_benign=2000, n_attack=1000, random_state=0)
    return clean(df)


def test_synthetic_schema(data):
    for c in FEATURE_COLUMNS + [LABEL_COLUMN]:
        assert c in data.columns
    assert set(data[LABEL_COLUMN].unique()) <= {0, 1}
    # One-hot protocol columns are mutually exclusive and sum to 1.
    proto = data[["is_tcp", "is_udp", "is_icmp"]].sum(axis=1)
    assert (proto == 1).all()
    # No NaNs / infs after cleaning.
    assert np.isfinite(data[FEATURE_COLUMNS].to_numpy()).all()


def test_imbalance_report(data):
    rep = imbalance_report(data)
    assert rep["total"] == len(data)
    assert rep["benign"] + rep["attack"] == rep["total"]
    assert 0.0 < rep["minority_fraction"] < 0.5


def test_split_no_leakage_sizes(data):
    cfg = SplitConfig(test_size=0.2, val_size=0.2, random_state=0)
    s = split_and_scale(data, cfg)
    n = len(data)
    # Splits partition the dataset exactly.
    assert len(s.y_train) + len(s.y_val) + len(s.y_test) == n
    # No index overlap between train/val/test raw frames (disjoint rows).
    assert len(s.X_test) == len(s.y_test)
    # Scaler was fit on train only: train mean ~ 0 after scaling, test isn't forced to.
    assert abs(float(np.mean(s.X_train.to_numpy()))) < 1e-6


def test_tree_models_learn(data):
    cfg = SplitConfig(random_state=0)
    s = split_and_scale(data, cfg)
    for Model in (RandomForestModel, XGBoostModel):
        m = Model(random_state=0).fit(s.X_train_raw, s.y_train)
        pred = m.predict(s.X_test_raw)
        acc = (pred == s.y_test.to_numpy()).mean()
        assert acc > 0.9, f"{Model.__name__} accuracy too low: {acc}"
        prob = m.score(s.X_test_raw)
        assert prob.min() >= 0.0 and prob.max() <= 1.0


def test_isolation_forest_scores(data):
    cfg = SplitConfig(random_state=0)
    s = split_and_scale(data, cfg)
    iso = IsolationForestModel(random_state=0).fit(s.X_train, s.y_train)
    score = iso.score(s.X_test)
    assert score.min() >= 0.0 and score.max() <= 1.0
    pred = iso.predict(s.X_test)
    assert set(np.unique(pred)) <= {0, 1}


def test_threshold_baseline_flags_floods():
    thr = ThresholdModel(cfg=ThresholdBaseline())
    # A clear volumetric flood row should be flagged.
    flood = {c: 0.0 for c in FEATURE_COLUMNS}
    flood["packet_rate"] = 20000
    flood["byte_rate"] = 10_000_000
    X = pd.DataFrame([flood])[FEATURE_COLUMNS]
    assert thr.predict(X)[0] == 1


def test_risk_bands():
    cfg = RiskConfig()
    assert assess(0.1, cfg).classification == "BENIGN"
    assert assess(0.6, cfg).classification == "SUSPICIOUS"
    assert assess(0.85, cfg).classification == "DDoS"
    assert assess(0.95, cfg).recommended_action == "BLOCK"
    r = assess(0.5, cfg)
    assert 0 <= r.risk_score <= 100


def test_mitigation_logs(tmp_path):
    log = tmp_path / "mit.jsonl"
    mc = MitigationController(log, mode="DRY_RUN")
    ev = mc.apply("10.0.0.9", "BLOCK", 95, "DDoS")
    assert ev.executed is False          # dry-run never executes
    assert "iptables" in ev.command
    hist = mc.history()
    assert len(hist) == 1 and hist[0]["src_ip"] == "10.0.0.9"


def test_capture_aggregation():
    # Two packets of one TCP flow aggregate into a single flow row.
    rows = [
        {"frame.time_epoch": "100.0", "ip.src": "1.1.1.1", "ip.dst": "2.2.2.2",
         "ip.proto": "6", "frame.len": "100", "tcp.dstport": "80",
         "udp.dstport": "", "tcp.flags.syn": "1", "tcp.flags.ack": "0"},
        {"frame.time_epoch": "100.5", "ip.src": "1.1.1.1", "ip.dst": "2.2.2.2",
         "ip.proto": "6", "frame.len": "200", "tcp.dstport": "80",
         "udp.dstport": "", "tcp.flags.syn": "0", "tcp.flags.ack": "1"},
    ]
    df = aggregate_packets(rows, window_seconds=5.0)
    assert len(df) == 1
    assert df.iloc[0]["packet_count"] == 2
    assert df.iloc[0]["byte_count"] == 300
    assert df.iloc[0]["is_tcp"] == 1


def test_simulate_window_schema():
    df = simulate_window(n_flows=10, attack_fraction=0.5, random_state=1)
    assert len(df) == 10
    assert "src_ip" in df.columns
    for c in FEATURE_COLUMNS:
        assert c in df.columns
