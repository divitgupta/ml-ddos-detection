"""API of the PCAP, Dataset Manager, Model Training, Model Comparison and Reports pages.

Everything runs against temporary folders and a small throwaway registry, so the
real artifacts, datasets and uploads are never touched.
"""

import csv
import io
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "webdash"))
sys.path.insert(0, str(ROOT / "tests"))

from ddos import dataset_preprocessor as dp  # noqa: E402
from ddos import model_trainer as mt  # noqa: E402
from ddos.capture import tshark_available  # noqa: E402
from ddos.config import RiskConfig  # noqa: E402
from ddos.features import FEATURE_COLUMNS_V2  # noqa: E402
from ddos.mitigation import MitigationController  # noqa: E402
from ddos.pcap_processor import PcapJobManager  # noqa: E402
from ddos.predictor import Predictor  # noqa: E402


@pytest.fixture(scope="module")
def artifacts(tmp_path_factory):
    """A tiny registry: v2 (hold-out, active) and v3 (CV, inactive) of two models."""
    from test_training import make_frame
    out = tmp_path_factory.mktemp("artifacts")
    plan = dp.CombinePlan(dp.INTERSECTION, list(FEATURE_COLUMNS_V2), [], {})
    tcfg = mt.TrainingConfig(datasets=["ds-a"], models=["DecisionTree", "NaiveBayes"])
    data = mt.build_training_data(make_frame(900), plan, tcfg)
    mt.run_training(tcfg, data=data, out_dir=out, progress=lambda *a: None)
    tcfg2 = mt.TrainingConfig(datasets=["ds-a"], models=["DecisionTree", "NaiveBayes"], activate_new=False,
                              default=mt.ModelSettings(method="cv5"))
    mt.run_training(tcfg2, data=data, out_dir=out, progress=lambda *a: None)
    return out


@pytest.fixture
def env(tmp_path, monkeypatch, artifacts):
    import app as webapp  # noqa: F401  (registers the blueprint)
    import pages_api
    import resources

    raw, processed = tmp_path / "raw", tmp_path / "processed"
    raw.mkdir()
    fake_cfg = SimpleNamespace(paths=SimpleNamespace(artifacts=artifacts, data_raw=raw, data_processed=processed),
                               risk=RiskConfig())
    monkeypatch.setattr(resources, "cfg", fake_cfg)
    monkeypatch.setattr(pages_api, "cfg", fake_cfg)
    monkeypatch.setattr(pages_api, "RAW", raw)
    monkeypatch.setattr(pages_api, "PROFILE_CACHE", processed / "profiles")
    monkeypatch.setattr(pages_api, "EXPORTS", processed / "exports")
    monkeypatch.setattr(pages_api, "TRAINING_YAML", tmp_path / "training.yaml")
    saved = dict(resources._res)
    resources._res.update(predictor=Predictor(artifacts, RiskConfig()),
                          pcap=PcapJobManager(tmp_path / "uploads"),
                          mitigation=MitigationController(tmp_path / "mit.jsonl"))
    yield SimpleNamespace(client=webapp.app.test_client(), raw=raw, tmp=tmp_path, artifacts=artifacts,
                          pages=pages_api, res=resources)
    resources._res.clear()
    resources._res.update(saved)


def wait_job(c, job_id, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        j = c.get(f"/api/jobs/{job_id}").get_json()
        if j["status"] != "running":
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


# ---------------------------------------------------------------- PCAP

needs_tshark = pytest.mark.skipif(not tshark_available(), reason="TShark not installed")


@needs_tshark
def test_pcap_upload_scores_windows_with_the_chosen_model(env):
    from pcap_utils import demo_packets, write_pcap
    p = env.tmp / "demo.pcap"
    write_pcap(p, demo_packets())
    c = env.client
    r = c.post("/api/pcap/upload", data={"file": (open(p, "rb"), "demo.pcap"), "model": "NaiveBayes", "window": "5"},
               content_type="multipart/form-data")
    job = r.get_json()
    assert r.status_code == 200 and job["model"] == "NaiveBayes"
    for _ in range(200):
        job = c.get(f"/api/pcap/jobs/{job['id']}").get_json()
        if job["status"] in ("done", "error"):
            break
        time.sleep(0.05)
    assert job["status"] == "done" and job["model"] == "NaiveBayes"
    s = job["summary"]
    assert s["flows"] == 4 and s["has_ground_truth"] is False
    assert sum(s["classifications"].values()) == 4 and "services" in s and "attack_types" in s
    w = c.get(f"/api/pcap/jobs/{job['id']}/windows").get_json()
    assert w["total"] == 3 and sum(sum(x["classes"].values()) for x in w["windows"]) == 4
    listed = c.get("/api/pcap/jobs").get_json()["jobs"]
    assert listed[0]["id"] == job["id"]


@needs_tshark
def test_bundled_capture_is_listed_and_analysed(env, monkeypatch):
    from pcap_utils import demo_packets, write_pcap
    samples = env.tmp / "pcaps"
    (samples / "lab").mkdir(parents=True)
    write_pcap(samples / "lab" / "demo.pcap", demo_packets())
    (samples / "notes.txt").write_text("not a capture")
    monkeypatch.setattr(env.pages, "SAMPLE_PCAPS", samples)
    c = env.client
    listed = c.get("/api/pcap/samples").get_json()["samples"]
    assert [s["path"] for s in listed] == ["lab/demo.pcap"]
    r = c.post("/api/pcap/samples/analyse", json={"path": "lab/demo.pcap", "model": "NaiveBayes", "window": 5})
    job = r.get_json()
    assert r.status_code == 200 and job["model"] == "NaiveBayes"
    for _ in range(200):
        job = c.get(f"/api/pcap/jobs/{job['id']}").get_json()
        if job["status"] in ("done", "error"):
            break
        time.sleep(0.05)
    assert job["status"] == "done" and job["summary"]["flows"] == 4
    assert (samples / "lab" / "demo.pcap").exists()          # the bundled file is copied, never moved


@pytest.mark.parametrize("path", ["../uploads/x.pcap", "notes.txt", "/etc/passwd", ""])
def test_bundled_capture_rejects_anything_not_listed(env, monkeypatch, path):
    samples = env.tmp / "pcaps"
    samples.mkdir()
    (samples / "notes.txt").write_text("not a capture")
    monkeypatch.setattr(env.pages, "SAMPLE_PCAPS", samples)
    r = env.client.post("/api/pcap/samples/analyse", json={"path": path, "model": "NaiveBayes"})
    assert r.status_code == 404


@pytest.mark.parametrize("name, data, msg", [
    ("notes.txt", b"hello", "Only .pcap"),
    ("x.pcap", None, "Choose"),
])
def test_pcap_upload_rejections(env, name, data, msg):
    form = {"model": "NaiveBayes"}
    if data is not None:
        form["file"] = (io.BytesIO(data), name)
    r = env.client.post("/api/pcap/upload", data=form, content_type="multipart/form-data")
    assert r.status_code == 400 and msg in r.get_json()["error"]


@needs_tshark
def test_corrupt_pcap_becomes_an_error_job(env):
    c = env.client
    r = c.post("/api/pcap/upload", data={"file": (io.BytesIO(b"\x00" * 64), "bad.pcap"), "model": "NaiveBayes"},
               content_type="multipart/form-data")
    job_id = r.get_json()["id"]
    for _ in range(100):
        job = c.get(f"/api/pcap/jobs/{job_id}").get_json()
        if job["status"] != "queued" and job["status"] != "processing":
            break
        time.sleep(0.05)
    assert job["status"] == "error" and "not recognised" in job["error"]


# ---------------------------------------------------------------- Dataset manager

def test_dataset_list_profile_plan_and_export(env):
    from test_datasets import write_cic2017, write_cic2019, write_unsw
    write_cic2019(env.raw / "mini2019.csv")
    (env.raw / "ids2017").mkdir()
    write_cic2017(env.raw / "ids2017" / "Friday.csv")
    write_unsw(env.raw / "unsw.csv")
    c = env.client

    ds = {d["id"]: d for d in c.get("/api/datasets").get_json()["datasets"]}
    assert set(ds) == {"mini2019", "ids2017", "unsw"} and not ds["mini2019"]["profiled"]
    assert c.get("/api/datasets/mini2019").status_code == 404          # not profiled yet

    for d in ds:
        job = c.post(f"/api/datasets/{d}/profile").get_json()
        assert wait_job(c, job["id"])["status"] == "done"
    ds = {d["id"]: d for d in c.get("/api/datasets").get_json()["datasets"]}
    assert all(d["profiled"] and d["compatible"] for d in ds.values())
    assert ds["ids2017"]["has_timestamp"] and ds["ids2017"]["has_ip_addresses"]

    prof = c.get("/api/datasets/ids2017").get_json()
    mapping = {m["label"]: m["class"] for m in prof["label_mapping"]}
    assert mapping["DoS Hulk"] == "DoS" and mapping["PortScan"] == "Other Attack"

    r = c.post("/api/datasets/plan", json={"datasets": ["mini2019", "ids2017"]}).get_json()
    assert r["plan"]["n_features"] == 28
    r = c.post("/api/datasets/plan", json={"datasets": ["mini2019", "unsw"]}).get_json()
    assert r["plan"]["n_features"] == 10 and "fwd_bytes_total" in r["plan"]["dropped"]
    r = c.post("/api/datasets/plan", json={"datasets": ["mini2019", "unsw"], "strategy": "impute_indicators"}).get_json()
    assert r["plan"]["warning"] and r["plan"]["indicators"]

    job = c.post("/api/datasets/export", json={"datasets": ["mini2019", "ids2017"], "name": "mix/../evil",
                                               "max_rows": 1000}).get_json()
    done = wait_job(c, job["id"])
    assert done["status"] == "done" and done["result"]["features"] == 28
    files = done["result"]["files"]
    assert files == ["mix____evil.csv", "mix____evil.config.json"]
    dl = c.get(f"/api/download/exports/{files[0]}")
    assert dl.status_code == 200 and b"label_class" in dl.data
    assert c.get("/api/download/exports/..%2Fsecret.csv").status_code == 404
    assert c.post("/api/datasets/plan", json={"datasets": ["nope"]}).status_code == 400


def test_dataset_upload_is_profiled(env):
    from test_datasets import write_cic2019
    p = env.tmp / "up.csv"
    write_cic2019(p)
    c = env.client
    r = c.post("/api/datasets/upload", data={"file": (open(p, "rb"), "my upload.csv")},
               content_type="multipart/form-data").get_json()
    assert r["id"] == "uploaded-my-upload"
    assert wait_job(c, r["job"])["status"] == "done"
    assert c.get("/api/datasets/uploaded-my-upload").get_json()["rows"] == 6
    bad = c.post("/api/datasets/upload", data={"file": (io.BytesIO(b"x"), "data.xlsx")},
                 content_type="multipart/form-data")
    assert bad.status_code == 400


# ---------------------------------------------------------------- Model training + registry

def test_training_config_round_trip_and_validation(env):
    c = env.client
    opts = c.get("/api/training/options").get_json()
    assert opts["models"] == mt.MODEL_NAMES + [mt.ENSEMBLE] and opts["test_sizes"] == [0.2, 0.25, 0.3]
    cfg = c.get("/api/training/config").get_json()
    cfg["enforce_identical"] = False
    cfg["per_model"] = {"SVM": {"method": "cv5", "test_size": 0.3, "split": "stratified", "test_dataset": None}}
    saved = c.put("/api/training/config", json=cfg).get_json()
    assert saved["per_model"]["SVM"]["method"] == "cv5"
    assert "cv5" in (env.tmp / "training.yaml").read_text()
    bad = dict(cfg, default={"method": "loo"})
    assert c.put("/api/training/config", json=bad).status_code == 400


def test_training_run_job_progress_and_single_run(env, monkeypatch):
    release = threading.Event()

    def fake_run(c, cfg=None, progress=None, **kw):
        for m in c.models:
            progress(m, "done in 0.1s -> F1 0.99")
        release.wait(5)
        return {"run_id": "20261130-000000-abcd", "activated": c.activate_new,
                "models": {m: {"version": "v9", "method": "holdout", "split": "stratified", "test_size": 0.2,
                               "final_test": {"f1": 0.99, "recall": 0.98, "false_positive_rate": 0.01},
                               "validation_cv": None, "train_seconds": 0.1} for m in c.models},
                "baseline": {"final_test": {"f1": 0.5}}, "data": {"rows": 100}}

    monkeypatch.setattr(env.pages.mt, "run_training", fake_run)
    c = env.client
    body = c.get("/api/training/config").get_json()
    body["models"] = ["DecisionTree", "NaiveBayes"]
    job = c.post("/api/training/run", json=body).get_json()
    assert job["status"] == "running"
    assert c.post("/api/training/run", json=body).status_code == 409        # one run at a time
    release.set()
    done = wait_job(c, job["id"])
    assert done["status"] == "done" and set(done["result"]["models"]) == {"DecisionTree", "NaiveBayes"}
    assert any("DecisionTree: done in" in line for line in done["log"])


def test_registry_listing_and_activation(env):
    c = env.client
    reg = {m["name"]: m for m in c.get("/api/registry").get_json()["models"]}
    assert reg["DecisionTree"]["active"] == "v2"
    assert [v["version"] for v in reg["DecisionTree"]["versions"]] == ["v2", "v3"]
    assert c.post("/api/registry/DecisionTree/activate", json={"version": "v9"}).status_code == 404
    ok = c.post("/api/registry/DecisionTree/activate", json={"version": "v3"}).get_json()
    assert ok["ok"]
    bench = c.get("/api/benchmark").get_json()
    assert bench["models"]["DecisionTree"]["version"] == "v3"
    assert bench["models"]["DecisionTree"]["validation_cv"]["folds"] == 5     # CV version shows its validation
    c.post("/api/registry/DecisionTree/activate", json={"version": "v2"})


# ---------------------------------------------------------------- Comparison + reports

def test_benchmark_and_reports(env):
    c = env.client
    b = c.get("/api/benchmark").get_json()
    assert set(b["models"]) == {"DecisionTree", "NaiveBayes"}
    ft = b["models"]["NaiveBayes"]["final_test"]
    assert ft["roc_curve"] and ft["confusion_matrix"] and b["baseline"]["final_test"]["f1"] is not None
    assert b["attack_type"]["accuracy"] is not None

    rows = list(csv.DictReader(io.StringIO(c.get("/api/reports/benchmark.csv").data.decode())))
    assert [r["model"] for r in rows] == ["DecisionTree", "NaiveBayes", "ThresholdBaseline"]
    assert {"f1", "false_negative_rate", "pr_auc", "tp", "cv_f1_mean"} <= set(rows[0])
    assert json.loads(c.get("/api/reports/benchmark.json").data)["models"]
    page = c.get("/api/reports/summary.html").data.decode()
    assert "Model benchmark" in page and "NaiveBayes" in page and "Limitations" in page
    session = json.loads(c.get("/api/reports/session.json").data)
    assert "generated" in session
    runs = c.get("/api/reports/runs").get_json()["runs"]
    assert len(runs) == 2 and {r["activated"] for r in runs} == {True, False}
    assert c.get(f"/api/reports/runs/{runs[0]['run_id']}.json").status_code == 200
    assert c.get("/api/reports/runs/..%2Fsecrets.json").status_code == 404
