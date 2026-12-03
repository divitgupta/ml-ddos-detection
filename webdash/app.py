"""Flask web dashboard for the ML DDoS detection platform.

Live Detection (this file's /api/step): ONE continuous traffic stream.
  * Start Traffic        -> windows of normal flows for the selected environment
  * Launch DDoS Attack   -> controlled attack flows are injected, ramping up
  * the selected ML model scores every flow; the banner, counts, attacker list and
    dry-run mitigation come ONLY from those predictions — never from the button
  * Stop Attack          -> injected traffic fades out, normal traffic continues

Traffic sources: synthetic (profile generator over real hold-out flows), live
TShark capture (with optional injected flows on top, labelled as simulated) and
PCAP replay (recorded files, never altered).

Run:   python webdash/app.py      (http://localhost:8501; in a Codespace it starts by itself)
  One process only: the live timeline and alerts are kept in process memory.
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from flask import Flask, jsonify, request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from ddos.capture import LiveCapture, default_interface, tshark_available  # noqa: E402
from ddos.features import FEATURE_COLUMNS_V2, FEATURE_GROUPS_V2, FEATURE_INFO_V2, protocol_name  # noqa: E402
from ddos.predictor import SchemaError  # noqa: E402
from ddos.traffic_profiles import load_profiles  # noqa: E402
from resources import (  # noqa: E402,F401  (shared with pages_api)
    _res, active_benchmark, cfg, generator, mitigation, pcap_jobs, predictor,
)

app = Flask(__name__, static_folder="static", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 520 * 1024 * 1024     # dataset uploads up to 500 MB
app.json.sort_keys = False      # keep schema / group / feature order as defined (not alphabetical)
ATTACK_RAMP = [0, 15, 40, 70, 100]       # injected attack flows per window, by attack level 0-4
BENIGN_FLOWS = (32, 44)                  # normal flows per synthetic window
RED_MIN_FLOWS, RED_MIN_SHARE = 3, 0.05   # banner turns red at >= 3 DDoS flows and >= 5% of the window
MAX_FLOWS_OUT = 200
LIVE_WINDOW_SECONDS = 1.0                # live windows: the page refreshes once a second

_lock = threading.Lock()
_rng = np.random.default_rng()


def _fresh_state() -> dict:
    return {"tick": 0, "timeline": [], "alerts": [], "attack_level": 0, "pcap_cursor": {},
            "totals": {"windows": 0, "flows": 0, "ddos": 0, "suspicious": 0, "mitigations": 0,
                       "injected": 0, "injected_detected": 0}}


_state = _fresh_state()


def _session_snapshot() -> dict:
    with _lock:
        return {k: _state[k] for k in ("tick", "timeline", "alerts", "attack_level", "totals")}


_res["session"] = _session_snapshot      # read by the Reports page


def _records(df: pd.DataFrame) -> list[dict]:
    return json.loads(df.to_json(orient="records")) if len(df) else []


# ---------------------------------------------------------------------------
# Static + catalogue endpoints
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return app.send_static_file("index.html")


@app.route("/api/models")
def api_models():
    try:
        p = predictor()
        models = p.models()
        default = p.default_model()
    except Exception as e:  # no registry yet
        return jsonify({"models": [], "default": None, "error": str(e), "live_capture": tshark_available(),
                        "default_interface": default_interface()})
    jobs = [j for j in pcap_jobs().list() if j["status"] == "done" and j["window_count"]]
    return jsonify({"models": models, "default": default, "live_capture": tshark_available(),
                    "default_interface": default_interface(), "pcap_jobs": jobs})


@app.route("/api/schema")
def api_schema():
    group_of = {f: g for g, fs in FEATURE_GROUPS_V2.items() for f in fs}
    return jsonify({
        "n_features": len(FEATURE_COLUMNS_V2),
        "groups": FEATURE_GROUPS_V2,
        "features": [{"name": f, "label": FEATURE_INFO_V2[f][0], "unit": FEATURE_INFO_V2[f][1],
                      "description": FEATURE_INFO_V2[f][2], "group": group_of[f]} for f in FEATURE_COLUMNS_V2],
    })


@app.route("/api/environments")
def api_environments():
    gen = generator()
    profs = load_profiles().public()
    for pid, p in profs.items():
        p["scenarios"] = gen.scenarios(pid) if gen else []
    return jsonify({"environments": list(profs.values()), "default": next(iter(profs)),
                    "traffic_source": gen.pool.source if gen else None,
                    "holdout": bool(gen and gen.pool.holdout)})


@app.route("/api/metrics")
def api_metrics():
    """Compact offline benchmark of the ACTIVE models (separate from live predictions)."""
    try:
        b = active_benchmark(include_curves=False)
    except Exception as e:
        return jsonify({"models": {}, "note": f"No benchmark yet ({e}). Run `make train-all`."})
    if not b["models"]:
        return jsonify({"models": {}, "note": "Run `make train-all` to benchmark the models."})
    keys = ["accuracy", "precision", "recall", "f1", "false_positive_rate", "false_negative_rate",
            "roc_auc", "pr_auc", "detection_latency_ms", "throughput_flows_per_s"]
    models = {}
    for name, m in b["models"].items():
        ft = m["final_test"]
        models[name] = {**{k: ft.get(k) for k in keys}, "version": m["version"], "method": m["method"],
                        "test_rows": m.get("test_rows")}
    if b["baseline"]:
        base = b["baseline"]["final_test"]
        models["ThresholdBaseline"] = {**{k: base.get(k) for k in keys}, "version": "rules",
                                       "method": "fixed rules", "test_rows": base.get("n")}
    test_rows = max((m.get("test_rows") or 0) for m in models.values())
    return jsonify({"test_rows": test_rows, "data": b["data"], "models": models})


@app.route("/api/state")
def api_state():
    with _lock:
        return jsonify({k: _state[k] for k in ("tick", "timeline", "alerts", "attack_level", "totals")})


@app.route("/api/reset", methods=["POST"])
def api_reset():
    global _state
    with _lock:
        _state = _fresh_state()
    _stop_live()
    # The mitigation audit log on disk is never cleared from the dashboard.
    return jsonify({"ok": True, "audit_log": str(cfg.paths.artifacts / "mitigation_log.jsonl")})


# ---------------------------------------------------------------------------
# Live detection step
# ---------------------------------------------------------------------------

def _label_flows(flows: pd.DataFrame, env: str, origin: str) -> pd.DataFrame:
    profiles = load_profiles()
    flows = flows.copy()
    names = [profiles.service_name(p, sp, env) for p, sp in
             zip(flows.get("protocol", 0), flows.get("service_port", flows.get("dst_port", 0)))]
    flows["service"] = [n for n, _ in names]
    flows["app"] = [a for _, a in names]
    flows["origin"], flows["scenario"], flows["unseen"] = origin, "", False
    return flows


def _banner(summary: dict, running_source: str) -> dict:
    total, ddos, susp = summary["total"], summary["ddos"], summary["suspicious"]
    if total == 0:
        return {"state": "idle", "title": "No flows in this window", "detail": ""}
    if ddos >= RED_MIN_FLOWS and ddos / total >= RED_MIN_SHARE:
        return {"state": "crit", "title": "DDoS attack detected",
                "detail": f"{ddos} of {total} flows classified as DDoS by the model"}
    if ddos or susp:
        return {"state": "warn", "title": "Suspicious traffic detected",
                "detail": f"{ddos} DDoS and {susp} suspicious of {total} flows — below the attack alert level"}
    return {"state": "ok", "title": "All clear", "detail": f"All {total} evaluated flows classified as normal"}


def _distribution(scored: pd.DataFrame, key: str) -> list[dict]:
    out = []
    for name, g in scored.groupby(key, sort=False):
        out.append({"name": str(name), "flows": int(len(g)),
                    "ddos": int((g["classification"] == "DDoS").sum()),
                    "suspicious": int((g["classification"] == "SUSPICIOUS").sum())})
    return sorted(out, key=lambda r: -r["flows"])


_ACTION_RANK = {"MONITOR": 0, "RATE_LIMIT": 1, "BLOCK": 2}


def _attackers(scored: pd.DataFrame) -> list[dict]:
    hit = scored[scored["classification"] == "DDoS"]
    out = []
    for ip, g in hit.groupby("src_ip"):
        types = Counter(t for t in g["attack_type"] if t)
        out.append({"ip": ip, "flows": int(len(g)), "max_risk": int(g["risk_score"].max()),
                    "attack_type": types.most_common(1)[0][0] if types else "",
                    "action": max(g["recommended_action"], key=lambda a: _ACTION_RANK.get(a, 0)),
                    "targets": sorted(set(g["service"]))[:3],
                    "simulated": bool((g["origin"] == "injected-attack").all())})
    return sorted(out, key=lambda r: (-r["max_risk"], -r["flows"]))


MAX_REPLAY_BATCH = 20   # PCAP windows one request may advance


@app.route("/api/step", methods=["POST"])
def api_step():
    """One window, or for PCAP replay up to MAX_REPLAY_BATCH consecutive windows.

    Replaying at 5x or max speed over a slow link (an SSH tunnel to another region
    takes ~1-2 s per request) would otherwise be capped at one window per round trip.
    Every window is processed in full (timeline, alerts, mitigation); only the last
    one's detail is returned, and the timeline in it already holds all of them.
    """
    data = request.get_json(silent=True) or {}
    n = 1
    if data.get("source") == "pcap":
        try:
            n = max(1, min(int(data.get("windows") or 1), MAX_REPLAY_BATCH))
        except (TypeError, ValueError):
            n = 1
    for _ in range(n - 1):
        rv = app.make_response(_step(data))
        if rv.status_code != 200 or (rv.get_json(silent=True) or {}).get("error"):
            return rv
    return _step(data)


_live_lock = threading.Lock()
_live: dict = {"capture": None}
# The dashboard's own HTTP port is left out of live captures: on lo / lo0 (and for
# forwarded Codespace requests) each page refresh would otherwise be scored as a flow.
DASHBOARD_PORT = int(os.environ.get("PORT", 8501))


def _stop_live() -> None:
    with _live_lock:
        cap, _live["capture"] = _live["capture"], None
    if cap is not None:
        cap.stop()


def _live_window(iface: str) -> pd.DataFrame:
    """Flows captured on `iface` since the previous call; starts TShark on first use.

    One TShark process keeps running between calls (see LiveCapture), so a window is
    simply "the last second" and the page can refresh every second.
    """
    fresh = False
    with _live_lock:
        cap = _live["capture"]
        if cap is not None and not cap.alive() and not cap.stopped:
            _live["capture"] = None                      # crashed: report why, restart next time
            raise RuntimeError(cap.failure_reason())
        if cap is None or cap.stopped or cap.interface != iface or cap.age() > LiveCapture.max_age_s:
            if cap is not None:
                cap.stop()
            cap = _live["capture"] = LiveCapture(iface, exclude_ports=(DASHBOARD_PORT,))
            fresh = True
    if fresh:
        time.sleep(LIVE_WINDOW_SECONDS)                  # let TShark start and collect the first second
    try:
        return cap.take_window()
    except RuntimeError:
        with _live_lock:
            if _live["capture"] is cap:
                _live["capture"] = None
        raise


def _step(data: dict):
    source = data.get("source", "synthetic")
    if source not in ("synthetic", "live", "pcap"):
        return jsonify({"error": f"Unknown traffic source {source!r}"}), 400
    if source != "live":
        _stop_live()
    try:
        pred = predictor()
        model = data.get("model") or pred.default_model()
        pred.resolve(model)
    except KeyError as e:
        return jsonify({"error": str(e)}), 400
    profiles = load_profiles()
    env = data.get("environment") or profiles.ids()[0]
    if env not in profiles.ids():
        return jsonify({"error": f"Unknown environment {env!r}"}), 400
    allowed = [a["id"] for a in profiles.get(env)["attacks"]]
    scenario = data.get("scenario") if data.get("scenario") in allowed else allowed[0]
    attack = bool(data.get("attack")) and source != "pcap"
    gen = generator()
    if gen is None and source == "synthetic":
        return jsonify({"error": "No flow data: run `make train-all` first."}), 503

    with _lock:
        level = min(_state["attack_level"] + 1, 4) if attack else max(_state["attack_level"] - 2, 0)
        _state["attack_level"] = level
    n_attack = ATTACK_RAMP[level]

    window_info = {"source": source, "environment": env, "scenario": scenario if n_attack else None,
                   "attack_level": level, "injected": 0, "trained": None, "scenario_source": None}
    if source == "synthetic":
        flows, info = gen.window(env, int(_rng.integers(*BENIGN_FLOWS, endpoint=True)),
                                 scenario if n_attack else None, n_attack)
        window_info.update(injected=info.injected, trained=info.trained, scenario_source=info.source)
        window_info["normal_source"] = info.normal_source
    elif source == "live":
        if not tshark_available():
            return jsonify({"error": "TShark is not installed on this server."}), 400
        iface = (data.get("interface") or default_interface()).strip()
        try:
            captured = _live_window(iface)
        except Exception as e:
            return jsonify({"error": f"TShark capture failed: {e}", "source": "live"})
        window_info.update(interface=iface, excluded_ports=[DASHBOARD_PORT],
                           captured_packets=captured.attrs.get("packets", 0),
                           captured_flows=len(captured), window_seconds=captured.attrs.get("window_seconds"))
        parts = [_label_flows(captured, env, "captured")] if len(captured) else []
        if n_attack and gen is not None:
            inj, info = gen.window(env, 0, scenario, n_attack)
            parts.append(inj)
            window_info.update(injected=info.injected, trained=info.trained, scenario_source=info.source)
        # A quiet second is a normal (empty) window, not an error.
        flows = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=FEATURE_COLUMNS_V2)
    else:
        job_id = data.get("pcap_job") or ""
        job = pcap_jobs().get(job_id)
        if job is None or job.status != "done" or not job.windows:
            return jsonify({"error": "Choose a processed PCAP file (PCAP Analysis page)."}), 400
        with _lock:
            cur = _state["pcap_cursor"].get(job_id, 0)
            _state["pcap_cursor"][job_id] = cur + 1
        w = job.windows[cur % len(job.windows)]
        flows = pd.DataFrame(w["flows"]).drop(columns=["probability", "risk_score", "classification",
                                                       "recommended_action", "confidence", "attack_type"],
                                              errors="ignore")
        window_info.update(pcap_job=job_id, pcap_file=job.filename, pcap_window=cur % len(job.windows) + 1,
                           pcap_windows=len(job.windows), replay_loop=cur // len(job.windows) + 1)
        if flows.empty:
            flows = pd.DataFrame(columns=FEATURE_COLUMNS_V2)
        else:
            flows = _label_flows(flows, env, "pcap")

    try:
        prediction = pred.predict(flows, model)
    except SchemaError as e:
        return jsonify({"error": str(e)}), 400
    scored = prediction.flows
    for col, default in (("service", "—"), ("origin", source), ("src_ip", ""), ("dst_ip", ""),
                         ("protocol", 0), ("dst_port", 0), ("service_port", 0)):
        if col not in scored:
            scored[col] = default
    scored["protocol_name"] = [protocol_name(p) for p in scored["protocol"].fillna(0)]

    cls = scored["classification"]
    summary = {"total": int(len(scored)), "benign": int((cls == "BENIGN").sum()),
               "suspicious": int((cls == "SUSPICIOUS").sum()), "ddos": int((cls == "DDoS").sum()),
               "mean_risk": float(scored["risk_score"].mean()) if len(scored) else 0.0}

    # Ground truth is known only for flows WE injected; used for reporting after prediction.
    injected = scored["origin"] == "injected-attack"
    known_normal = scored["origin"] == "synthetic-normal"
    truth = {
        "injected": int(injected.sum()),
        "injected_detected": int((injected & (cls == "DDoS")).sum()),
        "injected_flagged": int((injected & (cls != "BENIGN")).sum()),
        "normal_known": int(known_normal.sum()),
        "normal_flagged": int((known_normal & (cls != "BENIGN")).sum()),
        "captured": int((scored["origin"] == "captured").sum()),
        "captured_flagged": int(((scored["origin"] == "captured") & (cls != "BENIGN")).sum()),
    }
    attackers = _attackers(scored)

    with _lock:
        _state["tick"] += 1
        tick = _state["tick"]
        for a in attackers[:10]:
            ev = mitigation().apply(src_ip=a["ip"], action=a["action"], risk_score=a["max_risk"],
                                    classification="DDoS")
            _state["alerts"].insert(0, {"time": ev.iso_time, "src_ip": ev.src_ip, "risk": ev.risk_score,
                                        "action": ev.action, "mode": ev.mode, "command": ev.command,
                                        "attack_type": a["attack_type"], "flows": a["flows"],
                                        "targets": a["targets"], "simulated": a["simulated"], "window": tick})
        _state["alerts"] = _state["alerts"][:60]
        _state["timeline"].append({"t": tick, "benign": summary["benign"], "suspicious": summary["suspicious"],
                                   "ddos": summary["ddos"], "attack_level": level,
                                   "injected": truth["injected"], "detected": truth["injected_detected"]})
        _state["timeline"] = _state["timeline"][-60:]
        t = _state["totals"]
        t["windows"] += 1
        t["flows"] += summary["total"]
        t["ddos"] += summary["ddos"]
        t["suspicious"] += summary["suspicious"]
        t["mitigations"] += min(len(attackers), 10)
        t["injected"] += truth["injected"]
        t["injected_detected"] += truth["injected_detected"]
        totals = dict(t)
        timeline, alerts = list(_state["timeline"]), list(_state["alerts"])

    view = scored.sort_values("risk_score", ascending=False).head(MAX_FLOWS_OUT)
    cols = ["src_ip", "dst_ip", "src_port", "dst_port", "protocol_name", "service", "origin", "unseen",
            "classification", "risk_score", "probability", "recommended_action", "attack_type",
            "flow_packets_per_s", "flow_bytes_per_s", "avg_packet_size"]
    flows_out = _records(view.reindex(columns=cols))
    features = json.loads(view.reindex(columns=FEATURE_COLUMNS_V2).to_json(orient="values"))
    for rec, vec in zip(flows_out, features):
        rec["features"] = vec

    return jsonify({
        "tick": tick, "window": window_info, "model": prediction.info, "summary": summary,
        "banner": _banner(summary, source), "truth": truth, "totals": totals,
        "protocols": _distribution(scored, "protocol_name"), "services": _distribution(scored, "service"),
        "attackers": attackers[:20], "flows": flows_out, "timeline": timeline, "alerts": alerts,
    })


from pages_api import pages  # noqa: E402  (PCAP, datasets, training, comparison, reports)

app.register_blueprint(pages)


if __name__ == "__main__":
    # HTTP/1.1 keeps browser connections open between requests, so the once-a-second
    # refresh doesn't pay for a new connection through the Codespaces port forwarder.
    from werkzeug.serving import WSGIRequestHandler
    WSGIRequestHandler.protocol_version = "HTTP/1.1"
    app.run(host="0.0.0.0", port=DASHBOARD_PORT, threaded=True)
