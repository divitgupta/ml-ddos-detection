"""API for the PCAP Analysis, Dataset Manager, Model Training, Model Comparison
and Reports pages (the Live Detection endpoints are in app.py)."""

from __future__ import annotations

import csv
import html
import io
import json
import re
import shutil
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import yaml
from flask import Blueprint, Response, jsonify, request, send_from_directory

from ddos import dataset_loader as dl
from ddos import dataset_preprocessor as dp
from ddos import model_trainer as mt
from ddos.capture import tshark_available
from ddos.features import FEATURE_COLUMNS_V2
from ddos.pcap_processor import ALLOWED_EXTENSIONS, MAX_PCAP_BYTES
from ddos.traffic_profiles import load_profiles
from resources import (
    EXPORTS, PROFILE_CACHE, TRAINING_YAML, _res, active_benchmark, cfg, jobs, models_changed,
    pcap_jobs, predictor,
)

pages = Blueprint("pages", __name__)
RAW = cfg.paths.data_raw
SAMPLE_PCAPS = RAW.parent / "pcaps"     # captures shipped with the repository (data/pcaps/)
WINDOW_CHOICES = (1.0, 2.0, 5.0, 10.0)   # 1 s: replay at 1x refreshes every second


def _err(msg: str, code: int = 400):
    return jsonify({"error": msg}), code


# ---------------------------------------------------------------------------
# PCAP analysis
# ---------------------------------------------------------------------------

def _pcap_scorer(model_id: str):
    profiles = load_profiles()

    def score(flows):
        flows = flows.copy()
        names = [profiles.service_name(p, sp) for p, sp in zip(flows["protocol"], flows["service_port"])]
        flows["service"] = [n for n, _ in names]
        out = predictor().predict(flows, model_id).flows
        return out
    return score


def _pcap_options(form) -> tuple[str | None, float, str | None]:
    """Model and window for a PCAP job, from an upload form or a JSON body: (model, window, error)."""
    model = form.get("model") or predictor().default_model()
    try:
        predictor().resolve(model)
    except KeyError as e:
        return None, 0.0, str(e)
    try:
        window = float(form.get("window", 1))
    except (TypeError, ValueError):
        window = 1.0
    if window not in WINDOW_CHOICES:
        return None, 0.0, f"Window must be one of {WINDOW_CHOICES} seconds."
    return model, window, None


def _sample_pcaps() -> list[Path]:
    if not SAMPLE_PCAPS.is_dir():
        return []
    return sorted(p for p in SAMPLE_PCAPS.rglob("*")
                  if p.is_file() and p.suffix.lower() in ALLOWED_EXTENSIONS)


@pages.route("/api/pcap/samples")
def pcap_samples():
    """Captures that ship with the repository, so they can be analysed without an upload."""
    return jsonify({"samples": [{"path": p.relative_to(SAMPLE_PCAPS).as_posix(), "name": p.name,
                                 "size_bytes": p.stat().st_size} for p in _sample_pcaps()]})


@pages.route("/api/pcap/samples/analyse", methods=["POST"])
def pcap_sample_analyse():
    body = request.get_json(silent=True) or {}
    wanted = str(body.get("path", ""))
    # Only a file from the listing is accepted, never an arbitrary path.
    source = next((p for p in _sample_pcaps() if p.relative_to(SAMPLE_PCAPS).as_posix() == wanted), None)
    if source is None:
        return _err("Unknown bundled capture.", 404)
    if not tshark_available():
        return _err("TShark is not installed on this server, so captures cannot be read.")
    model, window, error = _pcap_options(body)
    if error:
        return _err(error)
    mgr = pcap_jobs()
    job, target = mgr.create(source.name, window_seconds=window)
    shutil.copyfile(source, target)
    job.model = model
    mgr.start(job, score_fn=_pcap_scorer(model))
    return jsonify(job.to_dict())


@pages.route("/api/pcap/upload", methods=["POST"])
def pcap_upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        return _err("Choose a .pcap or .pcapng file.")
    if Path(f.filename).suffix.lower() not in ALLOWED_EXTENSIONS:
        return _err("Only .pcap, .pcapng and .cap files are accepted.")
    if not tshark_available():
        return _err("TShark is not installed on this server, so captures cannot be read.")
    model, window, error = _pcap_options(request.form)
    if error:
        return _err(error)
    mgr = pcap_jobs()
    job, target = mgr.create(f.filename, window_seconds=window)
    written = 0
    with open(target, "wb") as out:
        while True:
            block = f.stream.read(1 << 20)
            if not block:
                break
            written += len(block)
            if written > MAX_PCAP_BYTES:
                out.close()
                target.unlink(missing_ok=True)
                job.status, job.error = "error", f"File is larger than {MAX_PCAP_BYTES // 2**20} MB."
                return _err(job.error)
            out.write(block)
    job.model = model
    mgr.start(job, score_fn=_pcap_scorer(model))
    return jsonify(job.to_dict())


@pages.route("/api/pcap/jobs")
def pcap_list():
    return jsonify({"jobs": pcap_jobs().list(), "tshark": tshark_available(),
                    "max_mb": MAX_PCAP_BYTES // 2**20, "windows": WINDOW_CHOICES})


@pages.route("/api/pcap/jobs/<job_id>")
def pcap_job(job_id):
    job = pcap_jobs().get(job_id)
    return jsonify(job.to_dict()) if job else _err("No such capture.", 404)


@pages.route("/api/pcap/jobs/<job_id>/windows")
def pcap_windows(job_id):
    job = pcap_jobs().get(job_id)
    if job is None:
        return _err("No such capture.", 404)
    start = int(request.args.get("start", 0))
    limit = min(int(request.args.get("limit", 500)), 2000)
    wins = pcap_jobs().windows(job_id, start, limit)
    out = []
    for w in wins:
        classes = {"BENIGN": 0, "SUSPICIOUS": 0, "DDoS": 0}
        for fl in w["flows"]:
            classes[fl.get("classification", "BENIGN")] = classes.get(fl.get("classification", "BENIGN"), 0) + 1
        out.append({"index": w["index"], "start": w["start"], "end": w["end"], "packets": w["packets"],
                    "flows": len(w["flows"]), "classes": classes, "protocol_packets": w["protocol_packets"]})
    return jsonify({"windows": out, "total": len(job.windows)})


# ---------------------------------------------------------------------------
# Dataset manager
# ---------------------------------------------------------------------------

def _dataset_summary(entry) -> dict:
    d = entry.to_dict(RAW)
    prof = dl.cached_profile(entry, PROFILE_CACHE)
    d["profiled"] = prof is not None
    if prof:
        d.update({k: prof.get(k) for k in ("family", "family_name", "compatible", "rows", "n_columns",
                                           "class_counts", "duplicate_rows", "missing_cells", "inf_cells",
                                           "n_usable_features", "has_timestamp", "has_ip_addresses",
                                           "unmapped_labels", "error")})
    running = [j for j in jobs._jobs.values() if j["kind"] == "profile" and j.get("dataset") == entry.id
               and j["status"] == "running"]
    d["profiling_job"] = running[0]["id"] if running else None
    return d


@pages.route("/api/datasets")
def datasets_list():
    return jsonify({"datasets": [_dataset_summary(e) for e in dl.discover(RAW)],
                    "max_upload_mb": dl.MAX_UPLOAD_BYTES // 2**20})


def _start_profile(entry):
    def run(job):
        job["log"].append(f"Profiling {entry.name} ({entry.size_bytes / 1e6:.1f} MB, {len(entry.files)} file(s))")
        prof = dl.profile(entry, PROFILE_CACHE, refresh=True)
        job["log"].append(f"Done: {prof.get('rows', 0):,} rows" if prof.get("compatible") else f"Not compatible: {prof.get('error')}")
        return {"id": entry.id, "compatible": prof.get("compatible")}
    return jobs.start("profile", run, dataset=entry.id)


@pages.route("/api/datasets/<ds_id>/profile", methods=["POST"])
def datasets_profile(ds_id):
    entry = dl.get_entry(RAW, ds_id)
    if entry is None:
        return _err("No such dataset.", 404)
    return jsonify(jobs.public(_start_profile(entry)))


@pages.route("/api/datasets/<ds_id>")
def datasets_get(ds_id):
    entry = dl.get_entry(RAW, ds_id)
    if entry is None:
        return _err("No such dataset.", 404)
    prof = dl.cached_profile(entry, PROFILE_CACHE)
    if prof is None:
        return _err("Not profiled yet.", 404)
    labels = dp.normalize_labels(__import__("pandas").Series(list(prof.get("label_counts", {}).keys())))
    prof = dict(prof)
    prof["label_mapping"] = [{"label": o, "class": c, "family": f, "rows": prof["label_counts"][o]}
                             for o, c, f in labels[["label_original", "label_class", "attack_family"]].itertuples(index=False)]
    return jsonify(prof)


@pages.route("/api/datasets/upload", methods=["POST"])
def datasets_upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        return _err("Choose a .csv file.")
    try:
        path = dl.save_upload(RAW, f.filename, f.stream)
    except ValueError as e:
        return _err(str(e))
    entry = next((e for e in dl.discover(RAW) if path in e.files), None)
    if entry is None:
        return _err("Saved, but the file could not be registered.", 500)
    job = _start_profile(entry)
    return jsonify({"id": entry.id, "job": job["id"]})


def _profiles_for(ids: list[str]) -> dict[str, dict]:
    out = {}
    for ds in ids:
        entry = dl.get_entry(RAW, ds)
        if entry is None:
            raise ValueError(f"No dataset {ds!r}.")
        prof = dl.cached_profile(entry, PROFILE_CACHE)
        if prof is None:
            raise ValueError(f"{entry.name} has not been profiled yet.")
        if not prof.get("compatible"):
            raise ValueError(f"{entry.name} is not compatible: {prof.get('error')}")
        out[ds] = prof
    return out


@pages.route("/api/datasets/plan", methods=["POST"])
def datasets_plan():
    body = request.get_json(silent=True) or {}
    ids, strategy = body.get("datasets") or [], body.get("strategy", dp.INTERSECTION)
    if not ids:
        return _err("Select at least one dataset.")
    try:
        profs = _profiles_for(ids)
        stand_ins = {k: SimpleNamespace(availability=p["availability"], variants=p["variants"]) for k, p in profs.items()}
        plan = dp.plan_combination(stand_ins, strategy)
    except ValueError as e:
        return _err(str(e))
    return jsonify({"plan": plan.to_dict(),
                    "availability": {k: p["availability"] for k, p in profs.items()},
                    "notes": {k: p.get("notes", {}) for k, p in profs.items()},
                    "rows": {k: p["rows"] for k, p in profs.items()}, "features": FEATURE_COLUMNS_V2})


@pages.route("/api/datasets/export", methods=["POST"])
def datasets_export():
    body = request.get_json(silent=True) or {}
    ids, strategy = body.get("datasets") or [], body.get("strategy", dp.INTERSECTION)
    name = re.sub(r"[^A-Za-z0-9_-]", "_", body.get("name") or "combined")[:60] or "combined"
    max_rows = int(body.get("max_rows") or 150_000)
    try:
        _profiles_for(ids)
    except ValueError as e:
        return _err(str(e))

    def run(job):
        adapted = {}
        for i, ds in enumerate(ids):
            job["log"].append(f"Loading {ds} (up to {max_rows:,} rows, stratified)")
            adapted[ds], _ = dl.load_profiled(dl.get_entry(RAW, ds), PROFILE_CACHE, max_rows=max_rows)
            job["progress"] = (i + 1) / (len(ids) + 1)
        df, plan = dp.combine(adapted, strategy)
        job["log"].append(f"Combined: {len(df):,} rows, {len(plan.features)} features")
        paths = dp.export_combined(df, plan, adapted, EXPORTS, name)
        return {"rows": len(df), "features": len(plan.features),
                "files": [Path(p).name for p in paths.values()]}
    return jsonify(jobs.public(jobs.start("export", run, name=name)))


@pages.route("/api/download/exports/<path:filename>")
def download_export(filename):
    if not re.match(r"^[A-Za-z0-9_-]+\.(csv|config\.json)$", filename):
        return _err("Not an export file.", 404)
    return send_from_directory(EXPORTS, filename, as_attachment=True)


# ---------------------------------------------------------------------------
# Model training
# ---------------------------------------------------------------------------

def _load_training_config() -> mt.TrainingConfig:
    return mt.TrainingConfig.from_yaml(TRAINING_YAML) if TRAINING_YAML.exists() else mt.TrainingConfig()


def _config_dict(c: mt.TrainingConfig) -> dict:
    d = c.to_dict()
    d["per_model"] = {k: v for k, v in d["per_model"].items()}
    return d


@pages.route("/api/training/options")
def training_options():
    datasets = []
    for e in dl.discover(RAW):
        prof = dl.cached_profile(e, PROFILE_CACHE)
        datasets.append({"id": e.id, "name": e.name, "profiled": prof is not None,
                         "compatible": bool(prof and prof.get("compatible")),
                         "rows": prof.get("rows") if prof else None,
                         "family": prof.get("family_name") if prof else None,
                         "has_timestamp": bool(prof and prof.get("has_timestamp")),
                         "has_ip_addresses": bool(prof and prof.get("has_ip_addresses"))})
    return jsonify({"models": mt.MODEL_NAMES + [mt.ENSEMBLE], "methods": list(mt.METHODS),
                    "splits": list(mt.SPLITS), "test_sizes": list(mt.TEST_SIZES), "targets": list(mt.TARGETS),
                    "strategies": [dp.INTERSECTION, dp.IMPUTE], "datasets": datasets})


@pages.route("/api/training/config", methods=["GET", "PUT"])
def training_config():
    if request.method == "GET":
        try:
            return jsonify(_config_dict(_load_training_config()))
        except ValueError as e:
            return _err(f"config/training.yaml is invalid: {e}")
    body = request.get_json(silent=True) or {}
    try:
        c = mt.TrainingConfig.from_dict(body)
    except (TypeError, ValueError) as e:
        return _err(str(e))
    _save_training_config(c)
    return jsonify(_config_dict(c))


def _save_training_config(c: mt.TrainingConfig) -> None:
    header = ("# Model training configuration — saved from the dashboard's Model Training page.\n"
              "# Fields are documented in README.md (Model training) and src/ddos/model_trainer.py.\n")
    TRAINING_YAML.parent.mkdir(parents=True, exist_ok=True)
    TRAINING_YAML.write_text(header + yaml.safe_dump(_config_dict(c), sort_keys=False))


@pages.route("/api/training/run", methods=["POST"])
def training_run():
    if jobs.running("training"):
        return _err("A training run is already in progress.", 409)
    body = request.get_json(silent=True)
    try:
        c = mt.TrainingConfig.from_dict(body) if body else _load_training_config()
    except (TypeError, ValueError) as e:
        return _err(str(e))
    if body:
        _save_training_config(c)
    total = len(c.models) + 2       # + baseline + attack-type model

    def run(job):
        done = {"n": 0}

        def progress(name, msg):
            job["log"].append(f"{name}: {msg}")
            if msg.startswith("done in") or name in (mt.BASELINE, mt.ATTACK_TYPE):
                done["n"] += 1
                job["progress"] = min(done["n"] / total, 0.99)

        bench = mt.run_training(c, cfg=cfg, progress=progress)
        if c.activate_new:
            models_changed()
        rows = {n: {"version": m["version"], "method": m["method"], "split": m["split"],
                    "test_size": m["test_size"], "f1": m["final_test"]["f1"], "recall": m["final_test"]["recall"],
                    "false_positive_rate": m["final_test"]["false_positive_rate"],
                    "cv_f1": (m["validation_cv"] or {}).get("summary", {}).get("f1"),
                    "seconds": m["train_seconds"]} for n, m in bench["models"].items()}
        return {"run_id": bench["run_id"], "activated": bench["activated"], "models": rows,
                "baseline_f1": bench["baseline"]["final_test"]["f1"], "rows": bench["data"]["rows"]}
    job = jobs.start("training", run, total=total)
    return jsonify(jobs.public(job))


@pages.route("/api/jobs/<job_id>")
def job_status(job_id):
    job = jobs.get(job_id)
    return jsonify(jobs.public(job)) if job else _err("No such job.", 404)


@pages.route("/api/registry")
def registry_list():
    reg = predictor().registry
    out = []
    for name, entry in reg.models().items():
        out.append({"name": name, "active": entry.get("active"),
                    "versions": [{"version": v, **meta} for v, meta in sorted(entry["versions"].items(),
                                                                                key=lambda kv: kv[0])]})
    return jsonify({"models": out})


@pages.route("/api/registry/<name>/activate", methods=["POST"])
def registry_activate(name):
    version = (request.get_json(silent=True) or {}).get("version")
    try:
        predictor().registry.set_active(name, version)
    except KeyError as e:
        return _err(str(e), 404)
    models_changed()
    return jsonify({"ok": True, "name": name, "active": version})


# ---------------------------------------------------------------------------
# Model comparison
# ---------------------------------------------------------------------------

@pages.route("/api/benchmark")
def benchmark():
    return jsonify(active_benchmark(include_curves=True))


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

REPORT_KEYS = ["accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate",
               "roc_auc", "pr_auc", "detection_latency_ms", "throughput_flows_per_s"]


def _benchmark_rows(b: dict) -> list[dict]:
    rows = []
    for name, m in b["models"].items():
        ft, cv = m["final_test"], (m.get("validation_cv") or {}).get("summary", {})
        cm = ft.get("confusion_matrix") or [[None, None], [None, None]]
        rows.append({"model": name, "version": m["version"], "method": m["method"], "split": m["split"],
                     "test_size": m["test_size"], "test_rows": m["test_rows"],
                     **{k: ft.get(k) for k in REPORT_KEYS},
                     "tn": cm[0][0], "fp": cm[0][1], "fn": cm[1][0], "tp": cm[1][1],
                     "cv_f1_mean": (cv.get("f1") or {}).get("mean"), "cv_f1_std": (cv.get("f1") or {}).get("std"),
                     "cv_recall_mean": (cv.get("recall") or {}).get("mean"),
                     "cv_fpr_mean": (cv.get("false_positive_rate") or {}).get("mean")})
    if b.get("baseline"):
        ft = b["baseline"]["final_test"]
        cm = ft.get("confusion_matrix")
        rows.append({"model": "ThresholdBaseline", "version": "rules", "method": "fixed rules",
                     "split": b["baseline"].get("split"), "test_size": b["baseline"].get("test_size"),
                     "test_rows": ft.get("n"), **{k: ft.get(k) for k in REPORT_KEYS},
                     "tn": cm[0][0], "fp": cm[0][1], "fn": cm[1][0], "tp": cm[1][1]})
    return rows


@pages.route("/api/reports/benchmark.csv")
def report_csv():
    rows = _benchmark_rows(active_benchmark(include_curves=False))
    buf = io.StringIO()
    if rows:
        cols = list(dict.fromkeys(k for r in rows for k in r))
        w = csv.DictWriter(buf, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=ddos_benchmark.csv"})


@pages.route("/api/reports/benchmark.json")
def report_json():
    return Response(json.dumps(active_benchmark(include_curves=True), indent=2, default=str),
                    mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=ddos_benchmark.json"})


@pages.route("/api/reports/session.json")
def report_session():
    snap = _res.get("session", lambda: {})()
    snap = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "note": "Live Detection session (in-memory)", **snap}
    return Response(json.dumps(snap, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=ddos_session.json"})


@pages.route("/api/reports/mitigation.jsonl")
def report_mitigation():
    path = cfg.paths.artifacts / "mitigation_log.jsonl"
    if not path.exists():
        return _err("No mitigation events logged yet.", 404)
    return send_from_directory(path.parent, path.name, as_attachment=True, mimetype="application/x-ndjson")


@pages.route("/api/reports/runs")
def report_runs():
    runs = []
    folder = cfg.paths.artifacts / "runs"
    for p in sorted(folder.glob("*.json"), reverse=True) if folder.exists() else []:
        try:
            b = json.loads(p.read_text())
        except json.JSONDecodeError:
            continue
        methods = sorted({m.get("method") for m in b.get("models", {}).values()})
        runs.append({"run_id": b.get("run_id"), "created": b.get("created"), "activated": b.get("activated"),
                     "models": len(b.get("models", {})), "methods": methods,
                     "datasets": b.get("data", {}).get("datasets"), "rows": b.get("data", {}).get("rows")})
    exports = sorted(p.name for p in EXPORTS.glob("*")) if EXPORTS.exists() else []
    return jsonify({"runs": runs, "exports": exports})


@pages.route("/api/reports/runs/<run_id>.json")
def report_run(run_id):
    if not re.match(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{4}$", run_id):
        return _err("No such run.", 404)
    return send_from_directory(cfg.paths.artifacts / "runs", f"{run_id}.json", as_attachment=True)


@pages.route("/api/reports/summary.html")
def report_summary():
    b = active_benchmark(include_curves=False)
    rows = _benchmark_rows(b)
    session = _res.get("session", lambda: {})()
    e = html.escape

    def num(v, pct=False, d=4):
        if v is None:
            return "—"
        return f"{100 * v:.2f}%" if pct else f"{v:.{d}f}"

    body = [f"<h1>ML-Based DDoS Detection — Report</h1><p class='muted'>Generated {e(time.strftime('%d %b %Y, %H:%M'))}"
            " · RVCE CSE · Cloud Computing EL</p>"]
    if b.get("data"):
        d = b["data"]
        body.append(f"<h2>Data</h2><p>{d['rows']:,} flows from {e(', '.join(d['datasets']))} · "
                    f"{d['n_features']} canonical features · {d['duplicates_dropped']:,} duplicates removed before "
                    f"splitting · training run {e(d['run_id'])}.</p>")
    body.append("<h2>Model benchmark (final hold-out test)</h2><table><tr><th>Model</th><th>Version</th>"
                "<th>Method</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th>"
                "<th>FNR</th><th>ROC-AUC</th><th>PR-AUC</th><th>ms/flow</th><th>CV F1 (mean ± std)</th></tr>")
    for r in sorted(rows, key=lambda r: -(r["f1"] or 0)):
        cv = f"{r['cv_f1_mean']:.4f} ± {r['cv_f1_std']:.4f}" if r.get("cv_f1_mean") is not None else "—"
        body.append(f"<tr><td>{e(r['model'])}</td><td>{e(str(r['version']))}</td><td>{e(str(r['method']))}</td>"
                    f"<td>{num(r['accuracy'])}</td><td>{num(r['precision'])}</td><td>{num(r['recall'])}</td>"
                    f"<td><b>{num(r['f1'])}</b></td><td>{num(r['false_positive_rate'], True)}</td>"
                    f"<td>{num(r['false_negative_rate'], True)}</td><td>{num(r['roc_auc'])}</td>"
                    f"<td>{num(r['pr_auc'])}</td><td>{num(r['detection_latency_ms'], d=5)}</td><td>{cv}</td></tr>")
    body.append("</table><p class='muted'>CV numbers are validation inside the training part (model selection); "
                "the other columns are the untouched hold-out test.</p>")
    at = b.get("attack_type")
    if at:
        body.append(f"<h2>Attack-type classification</h2><p>Accuracy {at['accuracy']:.4f}, macro F1 "
                    f"{at['macro_f1']:.4f} over {len(at['classes'])} attack families.</p>")
    if session and session.get("totals", {}).get("windows"):
        t = session["totals"]
        body.append(f"<h2>Live detection session</h2><p>{t['windows']} windows, {t['flows']:,} flows scored, "
                    f"{t['ddos']:,} DDoS and {t['suspicious']:,} suspicious verdicts, {t['mitigations']} dry-run "
                    f"mitigation actions. Injected attack flows detected: {t['injected_detected']:,} of "
                    f"{t['injected']:,}.</p>")
        alerts = session.get("alerts", [])[:20]
        if alerts:
            body.append("<table><tr><th>Time</th><th>Source IP</th><th>Attack type</th><th>Risk</th>"
                        "<th>Action</th><th>Mode</th></tr>")
            for a in alerts:
                body.append(f"<tr><td>{e(a['time'])}</td><td>{e(a['src_ip'])}</td><td>{e(a.get('attack_type') or '—')}"
                            f"</td><td>{a['risk']}</td><td>{e(a['action'])}</td><td>{e(a['mode'])}</td></tr>")
            body.append("</table>")
    body.append("<h2>Limitations</h2><ul><li>Industry environments are isolated lab simulations.</li>"
                "<li>ICMP floods (and HTTP floods without CIC-IDS2017) are not in the training data and are "
                "shown as unseen attacks.</li><li>HTTPS is identified by port only; encrypted content is never "
                "inspected.</li><li>Mitigation is dry-run: actions are logged, never enforced.</li>"
                "<li>Recorded PCAP files carry no labels: their results are predictions only.</li></ul>")
    page = ("<!doctype html><html><head><meta charset='utf-8'><title>DDoS Detection Report</title><style>"
            "body{font-family:system-ui,sans-serif;color:#111;max-width:1100px;margin:32px auto;padding:0 20px}"
            "h1{margin-bottom:4px}h2{margin-top:28px;border-bottom:1px solid #ddd;padding-bottom:4px}"
            ".muted{color:#666;font-size:.9em}table{border-collapse:collapse;width:100%;font-size:.85em}"
            "th,td{border:1px solid #ddd;padding:5px 7px;text-align:left}th{background:#f3f3f3}"
            "@media print{body{margin:0}}</style></head><body>" + "".join(body) +
            "<p class='muted'>Print this page (Ctrl/Cmd + P) to save it as a PDF.</p></body></html>")
    return Response(page, mimetype="text/html")
