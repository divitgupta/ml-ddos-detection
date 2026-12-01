"""Industry profiles, the synthetic traffic generator, the predictor and the detector wrapper."""

import ipaddress
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from ddos import model_trainer as mt  # noqa: E402
from ddos.config import RiskConfig  # noqa: E402
from ddos.feature_extractor import harmonize  # noqa: E402
from ddos.features import FEATURE_COLUMNS, FEATURE_COLUMNS_V2  # noqa: E402
from ddos.model_registry import ModelRegistry  # noqa: E402
from ddos.predictor import Predictor, SchemaError  # noqa: E402
from ddos.risk import assess  # noqa: E402
from ddos.traffic_profiles import FlowPool, Profiles, TrafficGenerator, load_profiles  # noqa: E402

PROFILES = ROOT / "config" / "profiles.yaml"
ATTACKER_NETS = [ipaddress.ip_network("203.0.113.0/24"), ipaddress.ip_network("198.51.100.0/24")]


def pool_frame(n=600, seed=0, http_rows=0):
    """Pool rows in the canonical schema: benign TCP/UDP, SYN flood (TCP), UDP flood (UDP)."""
    rng = np.random.default_rng(seed)
    kinds = rng.choice(["benign-tcp", "benign-udp", "syn", "udp"], n, p=[0.35, 0.25, 0.2, 0.2])
    kinds = np.r_[kinds, ["http"] * http_rows]
    X = pd.DataFrame(rng.lognormal(0, 1, (len(kinds), 28)), columns=FEATURE_COLUMNS_V2)
    tcp = np.isin(kinds, ["benign-tcp", "syn", "http"])
    X["is_tcp"], X["is_udp"], X["is_icmp"] = tcp.astype(int), (~tcp).astype(int), 0
    attack = ~np.isin(kinds, ["benign-tcp", "benign-udp"])
    for c in ("avg_packet_size", "flow_packets_per_s"):
        X[c] *= np.where(attack, 8.0, 1.0)
    fam = pd.Series(kinds).map({"benign-tcp": "Benign", "benign-udp": "Benign", "syn": "SYN flood",
                                "udp": "UDP flood", "http": "HTTP flood"})
    return X.assign(label_class=np.where(attack, "DDoS", "BENIGN"), attack_family=fam.to_numpy(),
                    label_original=fam.to_numpy(), __dataset="test")


@pytest.fixture(scope="module")
def gen():
    return TrafficGenerator(load_profiles(), FlowPool(pool_frame(), "test pool", True), seed=3)


# ---------------------------------------------------------------- profiles

def test_three_profiles_with_valid_services_and_attacks():
    p = load_profiles()
    assert p.ids() == ["banking", "healthcare", "military"]
    for pid in p.ids():
        prof = p.get(pid)
        assert abs(sum(s["share"] for s in prof["services"]) - 1) < 1e-9
        assert {"syn_flood", "udp_flood", "icmp_flood"} <= {a["id"] for a in prof["attacks"]}
    assert "http_flood" not in {a["id"] for a in p.get("military")["attacks"]}
    assert "http_flood" in {a["id"] for a in p.get("banking")["attacks"]}


def test_service_names_from_profile_then_well_known_ports():
    p = load_profiles()
    assert p.service_name(6, 9443, "banking") == ("UPI transaction API", "HTTPS")
    assert p.service_name(6, 104, "healthcare") == ("DICOM imaging", "DICOM")
    assert p.service_name(6, 443) == ("HTTPS", "HTTPS")          # outside any profile
    assert p.service_name(17, 5353) == ("mDNS", "mDNS")
    assert p.service_name(1, 0, "banking") == ("ICMP", "ICMP")
    assert p.service_name(6, 31337) == ("Other TCP", "—")


@pytest.mark.parametrize("edit, msg", [
    (lambda d: d["profiles"]["banking"]["services"][0].update(share=0.9), "add up"),
    (lambda d: d["profiles"]["banking"]["attacks"][0].update(target="Mainframe"), "not one of its services"),
    (lambda d: d["profiles"]["banking"]["attacks"][0].update(id="teardrop"), "unknown attack"),
])
def test_invalid_profiles_are_rejected(tmp_path, edit, msg):
    d = yaml.safe_load(PROFILES.read_text())
    edit(d)
    path = tmp_path / "p.yaml"
    path.write_text(yaml.safe_dump(d))
    with pytest.raises(ValueError, match=msg):
        Profiles.load(path)


# ---------------------------------------------------------------- generator

def test_normal_window_uses_profile_services_and_real_benign_rows(gen):
    df, info = gen.window("healthcare", 200)
    prof = load_profiles().get("healthcare")
    assert info.injected == 0 and (df["origin"] == "synthetic-normal").all()
    assert set(df["service"]) <= {s["name"] for s in prof["services"]}
    client = ipaddress.ip_network(prof["client_subnet"])
    assert all(ipaddress.ip_address(ip) in client for ip in df["src_ip"])
    for _, row in df.iterrows():   # protocol of the replayed row matches the service
        svc = next(s for s in prof["services"] if s["name"] == row["service"])
        assert row["dst_port"] == svc["port"]
        assert row["is_tcp"] == (svc["protocol"] == "TCP") and row["is_udp"] == (svc["protocol"] == "UDP")
    pool = gen.pool.frame[FEATURE_COLUMNS_V2].round(9).astype(str).agg("|".join, axis=1)
    got = df[FEATURE_COLUMNS_V2].round(9).astype(str).agg("|".join, axis=1)
    assert got.isin(set(pool)).all()                               # replayed, not invented
    for c in FEATURE_COLUMNS:
        assert c in df                                             # legacy columns for v1 models


def test_trained_attack_replays_pool_flows_from_attackers(gen):
    df, info = gen.window("banking", 30, "syn_flood", 40)
    atk = df[df["origin"] == "injected-attack"]
    assert info.trained is True and info.injected == len(atk) == 40
    assert (atk["service"] == "Online banking portal").all() and (atk["dst_port"] == 443).all()
    assert (atk["is_tcp"] == 1).all() and not atk["unseen"].any()
    assert all(any(ipaddress.ip_address(ip) in n for n in ATTACKER_NETS) for ip in atk["src_ip"])
    assert set(atk["dst_ip"]) == {load_profiles().server_ip("banking", "Online banking portal")}


def test_icmp_flood_is_generated_and_marked_unseen(gen):
    st = {s["id"]: s for s in gen.scenarios("military")}
    assert st["icmp_flood"]["trained"] is False and "unseen" in st["icmp_flood"]["source"]
    df, info = gen.window("military", 10, "icmp_flood", 25)
    atk = df[df["origin"] == "injected-attack"]
    assert info.trained is False and len(atk) == 25
    assert (atk["protocol"] == 1).all() and (atk["is_icmp"] == 1).all() and atk["unseen"].all()
    assert (atk["fwd_packets"] >= 20).all() and atk[FEATURE_COLUMNS_V2].notna().all().all()


def test_http_flood_unseen_without_data_and_trained_with_it():
    profiles = load_profiles()
    without = TrafficGenerator(profiles, FlowPool(pool_frame(), "p", True), seed=1)
    with_http = TrafficGenerator(profiles, FlowPool(pool_frame(http_rows=40), "p", True), seed=1)
    assert without.scenario_status("http_flood")["trained"] is False
    assert with_http.scenario_status("http_flood")["trained"] is True
    df, _ = without.window("banking", 0, "http_flood", 15)
    assert len(df) == 15 and (df["is_tcp"] == 1).all() and (df["service_port"] == 443).all()
    assert (df["psh_count"] > 0).all()                             # requests carry data


def test_unknown_environment(gen):
    with pytest.raises(KeyError, match="Unknown environment"):
        gen.window("casino", 10)


# ---------------------------------------------------------------- predictor

@pytest.fixture(scope="module")
def registry_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("art")
    frame = pool_frame(1500, seed=5)
    from ddos import dataset_preprocessor as dp
    plan = dp.CombinePlan(dp.INTERSECTION, list(FEATURE_COLUMNS_V2), [], {},
                          variants={f: ("presence-0/1" if f == "syn_count" else "canonical") for f in FEATURE_COLUMNS_V2})
    tcfg = mt.TrainingConfig(datasets=["test"], models=["XGBoost", "IsolationForest", "NaiveBayes"])
    data = mt.build_training_data(frame, plan, tcfg)
    mt.run_training(tcfg, data=data, out_dir=out, progress=lambda *a: None)
    return out


def test_predictor_lists_and_resolves_models(registry_dir):
    p = Predictor(registry_dir)
    ids = [m["id"] for m in p.models()]
    assert ids == ["XGBoost", "NaiveBayes", "IsolationForest"]
    assert p.default_model() == "XGBoost"
    assert p.resolve("XGBoost") == ("XGBoost", "v2")
    assert p.resolve("XGBoost@v2") == ("XGBoost", "v2")
    for bad in ("AttackType", "Prophet", "XGBoost@v9"):
        with pytest.raises(KeyError):
            p.resolve(bad)


def test_prediction_columns_and_risk_bands(registry_dir, gen):
    p = Predictor(registry_dir, RiskConfig())
    df, _ = gen.window("banking", 30, "udp_flood", 30)
    res = p.predict(df, "XGBoost")
    out = res.flows
    assert len(out) == 60 and res.info["n_features"] == 28 and res.info["missing_features"] == []
    for prob, cls, act, risk in out[["probability", "classification", "recommended_action", "risk_score"]].itertuples(index=False):
        a = assess(prob, RiskConfig())
        assert (cls, act, risk) == (a.classification, a.recommended_action, a.risk_score)
    flagged = out["probability"] >= 0.5
    assert (out.loc[flagged, "attack_type"] != "").all() and (out.loc[~flagged, "attack_type"] == "").all()
    assert res.info["attack_type_model"] == "v2"
    caught = (out.loc[out["origin"] == "injected-attack", "classification"] == "DDoS").mean()
    assert caught > 0.8


def test_model_never_sees_labels_ports_or_origin(registry_dir, gen):
    p = Predictor(registry_dir)
    df, _ = gen.window("banking", 20, "syn_flood", 20)
    lm = p.load("XGBoost")
    X, _ = p.features_for(df, lm)
    assert list(X.columns) == FEATURE_COLUMNS_V2
    a = p.predict(df, "XGBoost").flows["probability"]
    shuffled = df.assign(origin="synthetic-normal", service="x", src_ip="1.1.1.1", dst_port=1, scenario="")
    b = p.predict(shuffled, "XGBoost").flows["probability"]
    assert np.allclose(a, b)                                       # labels/ports change nothing


def test_schema_checks(registry_dir, gen):
    p = Predictor(registry_dir)
    df, _ = gen.window("banking", 10)
    with pytest.raises(SchemaError, match="none of the 28 features"):
        p.predict(df[["src_ip", "service"]], "XGBoost")
    partial = df.drop(columns=["flow_iat_std", "psh_count"])
    res = p.predict(partial, "XGBoost")
    assert res.info["missing_features"] == ["psh_count", "flow_iat_std"]
    with pytest.raises(SchemaError, match="needs features"):
        p.predict(partial, "XGBoost", strict=True)


def test_flag_counts_become_presence_for_presence_trained_models():
    X = pd.DataFrame({"syn_count": [0.0, 1.0, 37.0, np.nan], "ack_count": [5.0, 0.0, 2.0, 1.0]})
    h = harmonize(X, {"syn_count": "presence-0/1", "ack_count": "canonical"})
    assert h["syn_count"].tolist()[:3] == [0.0, 1.0, 1.0] and np.isnan(h["syn_count"].iloc[3])
    assert h["ack_count"].tolist() == [5.0, 0.0, 2.0, 1.0]


def test_empty_window_predicts_cleanly(registry_dir):
    res = Predictor(registry_dir).predict(pd.DataFrame(columns=FEATURE_COLUMNS_V2), "XGBoost")
    assert res.flows.empty and "classification" in res.flows


def test_registry_refuses_pipelines_that_reference_main(tmp_path):
    main = sys.modules["__main__"]

    class FromMain:
        pass
    FromMain.__module__, FromMain.__qualname__ = "__main__", "FromMainForTest"
    setattr(main, "FromMainForTest", FromMain)
    try:
        with pytest.raises(ValueError, match="__main__"):
            ModelRegistry(tmp_path).save("Broken", FromMain(), ["a"], {}, {})
        assert not (tmp_path / "Broken" / "v2").exists()
    finally:
        delattr(main, "FromMainForTest")


# ---------------------------------------------------------------- real artifacts

REAL = ROOT / "artifacts"


@pytest.mark.skipif(not (REAL / "models" / "registry.json").exists() or not (REAL / "holdout_flows.joblib").exists(),
                    reason="trained registry not present")
def test_detector_wrapper_and_next_window_on_real_artifacts():
    from ddos.capture import next_window
    from ddos.detector import Detector

    det = Detector()
    assert "XGBoost" in det.available and "ThresholdBaseline" in det.available
    assert not any(m.endswith("@v1-legacy") for m in det.available)   # old v1 ML models are not offered
    w = next_window(n_flows=40, attack_fraction=0.5, random_state=0)
    assert len(w) == 40 and all(c in w for c in FEATURE_COLUMNS_V2 + FEATURE_COLUMNS)
    for model in ("XGBoost", "ThresholdBaseline"):
        out = det.assess_batch(w, model_name=model)
        assert set(out["classification"]) <= {"BENIGN", "SUSPICIOUS", "DDoS"}
    assert 0.0 <= det.assess_flow(w.iloc[0].to_dict()).risk_score <= 100
