"""Live Detection API: one stream, attack ramp, banner from predictions, sources, errors."""

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "webdash"))
sys.path.insert(0, str(ROOT / "tests"))

ARTIFACTS = ROOT / "artifacts"
pytestmark = pytest.mark.skipif(
    not (ARTIFACTS / "models" / "registry.json").exists() or not (ARTIFACTS / "holdout_flows.joblib").exists(),
    reason="trained registry / hold-out pool not present (run make train-all)")


@pytest.fixture
def client(tmp_path):
    import app as webapp
    from ddos.mitigation import MitigationController

    webapp._res["mitigation"] = MitigationController(tmp_path / "mit.jsonl")   # keep the real audit log clean
    c = webapp.app.test_client()
    c.post("/api/reset")
    yield c, webapp
    webapp._res.pop("predictor", None)
    webapp._res.pop("mitigation", None)
    c.post("/api/reset")


def step(c, **kw):
    body = {"model": "XGBoost", "environment": "banking", "scenario": "syn_flood", **kw}
    r = c.post("/api/step", json=body)
    return r.status_code, r.get_json()


def test_catalogue_endpoints(client):
    c, _ = client
    assert c.get("/api/schema").get_json()["n_features"] == 28
    envs = c.get("/api/environments").get_json()
    assert [e["id"] for e in envs["environments"]] == ["banking", "healthcare", "military"]
    assert envs["holdout"] is True
    m = c.get("/api/models").get_json()
    ids = [x["id"] for x in m["models"]]
    assert m["default"] == "XGBoost" and "ThresholdBaseline" in ids
    assert not any(i.endswith("@v1-legacy") for i in ids)        # the old v1 ML models are not offered
    bench = c.get("/api/metrics").get_json()
    assert "ThresholdBaseline" in bench["models"] and bench["test_rows"] > 0


def test_attack_ramps_up_then_fades_out(client):
    c, _ = client
    levels, injected = [], []
    for attack in [False, False, True, True, True, True, True, False, False]:
        code, r = step(c, attack=attack)
        assert code == 200
        levels.append(r["window"]["attack_level"])
        injected.append(r["truth"]["injected"])
    assert levels == [0, 0, 1, 2, 3, 4, 4, 2, 0]
    assert injected == [0, 0, 15, 40, 70, 100, 100, 40, 0]
    assert 32 <= r["truth"]["normal_known"] <= 44                 # normal traffic never stops


def test_banner_and_alerts_follow_the_model(client):
    c, _ = client
    _, quiet = step(c, attack=False)
    # Normal traffic never raises the attack alert. (A rare single false positive can make
    # the banner amber — that is the real model talking; the exact banner logic is checked
    # with a stand-in model in test_attack_button_never_decides_the_banner.)
    assert quiet["banner"]["state"] in ("ok", "warn")
    assert quiet["summary"]["ddos"] < 3 and len(quiet["attackers"]) <= 1
    for _ in range(3):
        _, r = step(c, attack=True)
    assert r["banner"]["state"] == "crit"
    assert r["truth"]["injected_detected"] >= 0.9 * r["truth"]["injected"]
    assert r["attackers"] and all(a["simulated"] for a in r["attackers"])
    assert r["alerts"] and all(a["mode"] == "DRY_RUN" for a in r["alerts"])
    assert {p["name"] for p in r["protocols"]} <= {"TCP", "UDP", "ICMP"} and r["services"]


class FakePredictor:
    """Stands in for the model: returns one fixed class for every flow."""

    def __init__(self, real, cls):
        self.real, self.cls = real, cls

    def __getattr__(self, name):
        return getattr(self.real, name)

    def predict(self, flows, model_id, **kw):
        from ddos.predictor import Prediction
        out = flows.copy().reset_index(drop=True)
        prob = {"BENIGN": 0.01, "SUSPICIOUS": 0.6, "DDoS": 0.99}[self.cls]
        out["probability"], out["risk_score"], out["classification"] = prob, int(prob * 100), self.cls
        out["recommended_action"] = "BLOCK" if self.cls == "DDoS" else "MONITOR"
        out["confidence"], out["attack_type"] = 0.9, ""
        return Prediction(out, {"model": "Fake", "version": "v0", "n_features": 28, "missing_features": []})


def test_attack_button_never_decides_the_banner(client):
    c, webapp = client
    real = webapp.predictor()
    webapp._res["predictor"] = FakePredictor(real, "BENIGN")
    for _ in range(3):
        _, r = step(c, attack=True)                     # attack injected ...
    assert r["truth"]["injected"] > 0
    assert r["banner"]["state"] == "ok" and r["attackers"] == []   # ... but the model saw nothing
    c.post("/api/reset")
    webapp._res["predictor"] = FakePredictor(real, "DDoS")
    _, r = step(c, attack=False)                         # no attack ...
    assert r["truth"]["injected"] == 0
    assert r["banner"]["state"] == "crit"                # ... the model's verdict still rules


def test_unseen_scenario_is_labelled(client, monkeypatch):
    # Without ICMP floods in the training data the scenario is generated and marked unseen ...
    from ddos.traffic_profiles import FlowPool, TrafficGenerator

    c, webapp = client
    real = webapp.generator()
    no_icmp = FlowPool(real.pool.frame[real.pool.frame["attack_family"] != "ICMP flood"],
                       real.pool.source, real.pool.holdout)
    monkeypatch.setitem(webapp._res, "generator", TrafficGenerator(real.profiles, no_icmp, seed=1))
    for _ in range(2):
        _, r = step(c, attack=True, scenario="icmp_flood", environment="military")
    assert r["window"]["scenario"] == "icmp_flood" and r["window"]["trained"] is False
    assert any(f["unseen"] for f in r["flows"] if f["origin"] == "injected-attack")


def test_icmp_flood_replays_real_flows_when_trained_on(client):
    # ... with the lab captures in the mix, it replays real hold-out ICMP flood flows.
    c, webapp = client
    if not webapp.generator().scenario_status("icmp_flood")["trained"]:
        pytest.skip("the active training run has no ICMP flood flows")
    for _ in range(2):
        _, r = step(c, attack=True, scenario="icmp_flood", environment="military")
    assert r["window"]["trained"] is True
    atk = [f for f in r["flows"] if f["origin"] == "injected-attack"]
    assert atk and not any(f["unseen"] for f in atk) and all(f["protocol_name"] == "ICMP" for f in atk)


def test_flows_carry_all_28_features(client):
    c, _ = client
    _, r = step(c, attack=False)
    assert r["flows"] and all(len(f["features"]) == 28 for f in r["flows"])
    assert r["model"]["n_features"] == 28


def test_reset_clears_state_but_keeps_audit_log(client):
    c, webapp = client
    for _ in range(3):
        step(c, attack=True)
    log = webapp._res["mitigation"].log_path
    lines = log.read_text().count("\n")
    assert lines > 0
    c.post("/api/reset")
    s = c.get("/api/state").get_json()
    assert s["tick"] == 0 and s["timeline"] == [] and s["alerts"] == [] and s["attack_level"] == 0
    assert s["totals"]["flows"] == 0
    assert log.read_text().count("\n") == lines          # audit trail untouched


@pytest.mark.parametrize("body, code", [
    ({"environment": "casino"}, 400),
    ({"model": "Prophet"}, 400),
    ({"source": "satellite"}, 400),
    ({"source": "pcap", "pcap_job": "nope"}, 400),
])
def test_bad_requests(client, body, code):
    c, _ = client
    r = c.post("/api/step", json={"model": "XGBoost", **body})
    assert r.status_code == code and r.get_json()["error"]


def test_pcap_source_ignores_the_attack_button(client, tmp_path):
    from pcap_utils import demo_packets, write_pcap
    from ddos.capture import tshark_available
    from ddos.pcap_processor import PcapJobManager

    if not tshark_available():
        pytest.skip("TShark not installed")
    c, webapp = client
    mgr = PcapJobManager(tmp_path / "uploads")
    job, target = mgr.create("demo.pcap", window_seconds=5.0)
    write_pcap(target, demo_packets())
    mgr.start(job, background=False)
    webapp._res["pcap"] = mgr
    try:
        codes = []
        for i in range(4):
            code, r = step(c, source="pcap", pcap_job=job.id, attack=True)
            codes.append(code)
            assert r["window"]["attack_level"] == 0 and r["truth"]["injected"] == 0
        assert codes == [200] * 4
        assert r["window"]["pcap_window"] == 1 and r["window"]["replay_loop"] == 2   # 3 windows, looping
    finally:
        webapp._res.pop("pcap", None)



def test_pcap_replay_batches_several_windows_per_request(client):
    """5x / max replay over a slow link: one request may advance up to 20 windows."""
    c, webapp = client
    jobs = [j for j in webapp.pcap_jobs().list() if j["status"] == "done" and j["window_count"] >= 3]
    if not jobs:
        pytest.skip("no processed PCAP with 3+ windows on this machine")
    job = jobs[0]
    body = {"model": "XGBoost", "environment": "banking", "source": "pcap", "pcap_job": job["id"]}
    one = c.post("/api/step", json=body).get_json()
    three = c.post("/api/step", json={**body, "windows": 3}).get_json()
    assert one["window"]["pcap_window"] == 1
    assert three["window"]["pcap_window"] == 4                      # windows 2, 3, 4 processed
    assert [p["t"] for p in three["timeline"]][-4:] == [1, 2, 3, 4]
    capped = c.post("/api/step", json={**body, "windows": 999}).get_json()
    assert capped["tick"] == 4 + webapp.MAX_REPLAY_BATCH
    synthetic = c.post("/api/step", json={"model": "XGBoost", "environment": "banking", "windows": 5}).get_json()
    assert synthetic["tick"] == capped["tick"] + 1                   # batching is for PCAP replay only
