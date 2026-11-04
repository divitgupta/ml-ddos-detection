"""Flask web dashboard for the DDoS detector (replaces the Streamlit UI).

A real web app: Flask exposes JSON APIs, the front-end (static HTML/CSS/JS +
Chart.js) calls them. It reuses the same detection backend (detector, capture,
mitigation, risk) as everything else, so the UI is swappable without touching the
ML pipeline.

Run locally:   python webdash/app.py            (http://localhost:8501)
Run (prod):    gunicorn -w 1 webdash.app:app -b 0.0.0.0:8501
  Use ONE worker: the live timeline/alerts are kept in process memory.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

from flask import Flask, jsonify, request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos.capture import next_window, tshark_available  # noqa: E402
from ddos.config import load_config  # noqa: E402
from ddos.detector import Detector  # noqa: E402
from ddos.mitigation import MitigationController  # noqa: E402

app = Flask(__name__, static_folder="static", static_url_path="")

cfg = load_config()
_detector: Detector | None = None
_mit: MitigationController | None = None
_lock = threading.Lock()
_state = {"tick": 0, "timeline": [], "alerts": []}

# Columns shown in the flows table / scatter.
_FLOW_COLS = [
    "src_ip", "classification", "risk_score", "probability",
    "recommended_action", "packet_rate", "byte_rate", "syn_ack_ratio",
    "conn_frequency",
]


def _get_detector() -> Detector:
    global _detector, _mit
    if _detector is None:
        _detector = Detector(cfg)
        _mit = MitigationController(cfg.paths.artifacts / "mitigation_log.jsonl")
    return _detector


@app.route("/")
def index():
    return app.send_static_file("index.html")


@app.route("/api/models")
def api_models():
    try:
        det = _get_detector()
    except Exception as e:
        return jsonify({"models": [], "default": None, "error": str(e)})
    default = "XGBoost" if "XGBoost" in det.available else (
        det.available[0] if det.available else None)
    return jsonify({
        "models": det.available,
        "default": default,
        "live_capture": tshark_available(),
    })


@app.route("/api/metrics")
def api_metrics():
    p = cfg.paths.artifacts / "metrics.json"
    if p.exists():
        return jsonify(json.loads(p.read_text()))
    return jsonify({"models": {}})


@app.route("/api/state")
def api_state():
    with _lock:
        return jsonify(dict(_state))


@app.route("/api/reset", methods=["POST"])
def api_reset():
    with _lock:
        _state["tick"] = 0
        _state["timeline"] = []
        _state["alerts"] = []
    return jsonify({"ok": True})


@app.route("/api/step", methods=["POST"])
def api_step():
    det = _get_detector()
    data = request.get_json(silent=True) or {}
    phase = data.get("phase", "normal")
    model = data.get("model") or "XGBoost"
    live = bool(data.get("live"))
    interface = (data.get("interface") or "en0").strip()

    if live and tshark_available():
        # Capture real traffic from the interface with TShark, then classify it.
        from ddos.capture import capture_window
        try:
            flows = capture_window(interface=interface, window_seconds=5.0)
        except Exception as e:
            return jsonify({"error": f"TShark capture failed: {e}", "source": "tshark"})
        if flows.empty:
            return jsonify({"error": "No packets captured in that window — "
                            "try another interface or generate some traffic.",
                            "source": "tshark"})
        source = "tshark"
    else:
        # phase -> (window size, attack fraction). "extreme" = full-scale flood.
        n_flows, frac = {
            "normal": (40, 0.0),
            "surge": (40, 0.55),
            "extreme": (90, 0.95),
        }.get(phase, (40, 0.0))
        flows = next_window(n_flows=n_flows, attack_fraction=frac)
        source = "capture"
    scored = det.assess_batch(flows, model_name=model)

    counts = scored["classification"].value_counts().to_dict()
    benign = int(counts.get("BENIGN", 0))
    susp = int(counts.get("SUSPICIOUS", 0))
    ddos = int(counts.get("DDoS", 0))
    mean_risk = float(scored["risk_score"].mean())

    with _lock:
        _state["tick"] += 1
        tick = _state["tick"]
        _state["timeline"].append(
            {"t": tick, "benign": benign, "suspicious": susp, "ddos": ddos})
        _state["timeline"] = _state["timeline"][-60:]

        high = scored[scored["classification"] == "DDoS"] \
            .sort_values("risk_score", ascending=False)
        for _, row in high.head(5).iterrows():
            ev = _mit.apply(
                src_ip=str(row["src_ip"]),
                action=str(row["recommended_action"]),
                risk_score=int(row["risk_score"]),
                classification="DDoS",
            )
            _state["alerts"].insert(0, {
                "time": ev.iso_time, "src_ip": ev.src_ip,
                "risk": ev.risk_score, "action": ev.action, "mode": ev.mode,
            })
        _state["alerts"] = _state["alerts"][:40]
        timeline = list(_state["timeline"])
        alerts = list(_state["alerts"])

    # to_json handles numpy types cleanly, then back to python objects.
    flows_out = json.loads(scored[_FLOW_COLS].to_json(orient="records"))

    return jsonify({
        "tick": tick,
        "source": source,
        "summary": {
            "total": len(scored), "benign": benign,
            "suspicious": susp, "ddos": ddos, "mean_risk": mean_risk,
        },
        "flows": flows_out,
        "timeline": timeline,
        "alerts": alerts,
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8501)
