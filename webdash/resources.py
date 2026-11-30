"""Shared, lazily created resources for every dashboard page.

Kept in their own module so the live endpoints (app.py) and the other pages
(pages_api.py) share ONE predictor, generator and job list — even when app.py
runs as a script (where it is `__main__`).
"""

from __future__ import annotations

import json
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from ddos.config import load_config  # noqa: E402
from ddos.mitigation import MitigationController  # noqa: E402
from ddos.model_registry import LEGACY_VERSION as LEGACY  # noqa: E402
from ddos.pcap_processor import PcapJobManager  # noqa: E402
from ddos.predictor import Predictor  # noqa: E402
from ddos.traffic_profiles import default_generator  # noqa: E402

cfg = load_config()
UPLOADS = ROOT / "data" / "uploads"
EXPORTS = cfg.paths.data_processed / "exports"
PROFILE_CACHE = cfg.paths.data_processed / "profiles"
TRAINING_YAML = ROOT / "config" / "training.yaml"

_res: dict = {}


def predictor() -> Predictor:
    if "predictor" not in _res:
        _res["predictor"] = Predictor(cfg.paths.artifacts, cfg.risk)
    return _res["predictor"]


def generator():
    if "generator" not in _res:
        _res["generator"] = default_generator(cfg)
    return _res["generator"]


def mitigation() -> MitigationController:
    if "mitigation" not in _res:
        _res["mitigation"] = MitigationController(cfg.paths.artifacts / "mitigation_log.jsonl")
    return _res["mitigation"]


def pcap_jobs() -> PcapJobManager:
    if "pcap" not in _res:
        _res["pcap"] = PcapJobManager(UPLOADS)
    return _res["pcap"]


def models_changed() -> None:
    """After training or activation: reload the predictor and the hold-out traffic pool."""
    _res.pop("predictor", None)
    _res.pop("generator", None)


# ---------------------------------------------------------------------------
# Background jobs (profiling, export, training)
# ---------------------------------------------------------------------------

class Jobs:
    def __init__(self):
        self._jobs: dict[str, dict] = {}
        self._lock = threading.Lock()

    def start(self, kind: str, fn, **meta) -> dict:
        job = {"id": uuid.uuid4().hex[:10], "kind": kind, "status": "running", "progress": 0.0,
               "log": [], "result": None, "error": None, "started": time.time(), "finished": None, **meta}
        with self._lock:
            self._jobs[job["id"]] = job

        def run():
            try:
                job["result"] = fn(job)
                job["status"] = "done"
                job["progress"] = 1.0
            except Exception as e:   # shown to the user on the page
                job["status"], job["error"] = "error", str(e)
                job["log"].append("ERROR: " + str(e))
                traceback.print_exc()
            finally:
                job["finished"] = time.time()

        threading.Thread(target=run, name=f"job-{kind}", daemon=True).start()
        return job

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            return self._jobs.get(job_id)

    def running(self, kind: str) -> dict | None:
        with self._lock:
            return next((j for j in self._jobs.values() if j["kind"] == kind and j["status"] == "running"), None)

    @staticmethod
    def public(job: dict) -> dict:
        out = {k: v for k, v in job.items() if k != "result"}
        out["log"] = job["log"][-200:]
        out["elapsed"] = round((job["finished"] or time.time()) - job["started"], 1)
        if job["status"] == "done":
            out["result"] = job["result"]
        return out


jobs = Jobs()


# ---------------------------------------------------------------------------
# Benchmark of the ACTIVE models (from the registry)
# ---------------------------------------------------------------------------

def active_benchmark(include_curves: bool = True) -> dict:
    """Offline metrics of the active canonical-schema models, plus the rule baseline.

    Built from the registry, so activating another version updates every page.
    Legacy (v1) versions are listed separately: they were measured on a
    different test set and are not mixed into the comparison.
    """
    reg = predictor().registry
    out = {"models": {}, "legacy": {}, "attack_type": None, "baseline": None, "data": None}
    for name, entry in reg.models().items():
        version = entry.get("active")
        if not version:
            continue
        meta = entry["versions"][version]
        metrics = reg.metrics(name, version)
        config = reg.config(name, version)
        if name == "AttackType":
            out["attack_type"] = {"version": version, **metrics.get("final_test", {})}
            continue
        row = {"version": version, "method": config.get("method"), "split": config.get("split"),
               "test_size": config.get("test_size"), "test_dataset": config.get("test_dataset"),
               "datasets": config.get("datasets"), "params": config.get("params"),
               "train_rows": config.get("train_rows"), "test_rows": config.get("test_rows"),
               "trained_on_rows": config.get("trained_on_rows"), "train_seconds": config.get("train_seconds"),
               "run_id": config.get("run_id"), "final_test": dict(metrics.get("final_test") or {}),
               "validation_cv": metrics.get("validation_cv"),
               "feature_importance": metrics.get("feature_importance")}
        if not include_curves:
            row["final_test"].pop("roc_curve", None)
            row["final_test"].pop("pr_curve", None)
        if meta.get("schema") != "legacy-14":
            out["models"][name] = row
    # v1-legacy versions (the presentation models), active or not.
    for name, entry in reg.models().items():
        if LEGACY in entry.get("versions", {}):
            m = reg.metrics(name, LEGACY)
            out["legacy"][name] = {"version": LEGACY, "active": entry.get("active") == LEGACY,
                                   "final_test": m.get("final_test") or {},
                                   "note": "measured on the pre-v2 test set (14-feature schema)"}
    bench_path = cfg.paths.artifacts / "benchmark.json"
    if bench_path.exists():
        b = json.loads(bench_path.read_text())
        base = dict(b.get("baseline") or {})
        if base:
            if not include_curves:
                base.get("final_test", {}).pop("roc_curve", None)
                base.get("final_test", {}).pop("pr_curve", None)
            out["baseline"] = base
        out["data"] = {k: b["data"].get(k) for k in ("rows", "datasets", "n_features", "features",
                                                      "duplicates_dropped", "class_counts", "target")}
        out["data"]["run_id"] = b.get("run_id")
        out["data"]["created"] = b.get("created")
    return out
