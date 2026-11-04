"""Streamlit dashboard: traffic, risk scoring, alerts and controlled mitigation.

Run:  streamlit run dashboard/app.py

It drives a live loop of capture windows (real TShark on EC2, or simulated for a
laptop demo), scores every flow with the selected model, raises alerts, and logs
a controlled mitigation action for high-risk source IPs.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

# Make the src/ package importable whether run from repo root or elsewhere.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ddos.config import load_config  # noqa: E402
from ddos.capture import simulate_window, tshark_available, capture_window  # noqa: E402
from ddos.detector import Detector  # noqa: E402
from ddos.features import FEATURE_LABELS  # noqa: E402
from ddos.mitigation import MitigationController  # noqa: E402

# --- validated data-viz palette (light + dark aware via Streamlit theme) ----
PALETTE = {
    "blue": "#2a78d6",
    "orange": "#eb6834",
    "aqua": "#1baf7a",
    "good": "#0ca30c",
    "warning": "#fab219",
    "serious": "#ec835a",
    "critical": "#d03b3b",
    "muted": "#898781",
    "grid": "#e1e0d9",
}
CLASS_COLOR = {"BENIGN": PALETTE["good"], "SUSPICIOUS": PALETTE["warning"], "DDoS": PALETTE["critical"]}

st.set_page_config(page_title="ML DDoS Detection", page_icon="🛡️", layout="wide")


@st.cache_resource
def _load():
    cfg = load_config()
    detector = Detector(cfg)
    mit = MitigationController(cfg.paths.artifacts / "mitigation_log.jsonl")
    return cfg, detector, mit


def _init_state():
    ss = st.session_state
    ss.setdefault("flows", pd.DataFrame())
    ss.setdefault("timeline", [])        # list of {t, benign, suspicious, ddos}
    ss.setdefault("alerts", [])          # recent alert dicts
    ss.setdefault("running", False)
    ss.setdefault("phase", "normal")     # normal | surge
    ss.setdefault("tick", 0)


def _metrics_json(cfg) -> dict | None:
    p = cfg.paths.artifacts / "metrics.json"
    if p.exists():
        return json.loads(p.read_text())
    return None


def _timeline_chart(timeline: list[dict]) -> alt.Chart:
    if not timeline:
        return alt.Chart(pd.DataFrame({"t": [], "count": [], "class": []})).mark_line()
    df = pd.DataFrame(timeline)
    long = df.melt("t", value_vars=["benign", "suspicious", "ddos"],
                   var_name="class", value_name="count")
    cmap = {"benign": PALETTE["good"], "suspicious": PALETTE["warning"], "ddos": PALETTE["critical"]}
    return (
        alt.Chart(long)
        .mark_line(point=True, strokeWidth=2)
        .encode(
            x=alt.X("t:Q", title="Capture window"),
            y=alt.Y("count:Q", title="Flows"),
            color=alt.Color("class:N",
                            scale=alt.Scale(domain=list(cmap), range=list(cmap.values())),
                            legend=alt.Legend(title="Class")),
            tooltip=["t", "class", "count"],
        )
        .properties(height=260)
    )


def _risk_scatter(flows: pd.DataFrame) -> alt.Chart:
    if flows.empty:
        return alt.Chart(pd.DataFrame({"packet_rate": [], "risk_score": []})).mark_point()
    dom = ["BENIGN", "SUSPICIOUS", "DDoS"]
    rng = [CLASS_COLOR[c] for c in dom]
    return (
        alt.Chart(flows)
        .mark_circle(size=90, opacity=0.75, stroke="white", strokeWidth=1)
        .encode(
            x=alt.X("packet_rate:Q", title=FEATURE_LABELS["packet_rate"], scale=alt.Scale(zero=False)),
            y=alt.Y("risk_score:Q", title="Risk score", scale=alt.Scale(domain=[0, 100])),
            color=alt.Color("classification:N",
                            scale=alt.Scale(domain=dom, range=rng),
                            legend=alt.Legend(title="Classification")),
            tooltip=["src_ip", "classification", "risk_score", "probability",
                     "packet_rate", "byte_rate", "syn_ack_ratio"],
        )
        .properties(height=320)
    )


def _step(detector: Detector, mit: MitigationController, model: str, cfg):
    """Advance one capture window, score it, raise alerts, log mitigation."""
    ss = st.session_state
    use_live = ss.get("live_capture", False) and tshark_available()
    if use_live:
        try:
            flows = capture_window(interface=ss.get("iface", "eth0"), window_seconds=5.0)
            if "src_ip" not in flows:
                flows.insert(0, "src_ip", "unknown")
        except Exception as e:  # fall back to simulation on any capture error
            st.warning(f"Live capture failed ({e}); using simulation.")
            flows = simulate_window(n_flows=40, attack_fraction=0.0)
    else:
        frac = 0.0 if ss.phase == "normal" else 0.55
        flows = simulate_window(n_flows=40, attack_fraction=frac)

    if flows.empty:
        return

    scored = detector.assess_batch(flows, model_name=model)
    ss.flows = scored
    ss.tick += 1

    counts = scored["classification"].value_counts().to_dict()
    ss.timeline.append(
        {
            "t": ss.tick,
            "benign": int(counts.get("BENIGN", 0)),
            "suspicious": int(counts.get("SUSPICIOUS", 0)),
            "ddos": int(counts.get("DDoS", 0)),
        }
    )
    ss.timeline = ss.timeline[-60:]

    # Alerts + mitigation for the worst flows.
    high = scored[scored["classification"] == "DDoS"].sort_values("risk_score", ascending=False)
    for _, row in high.head(5).iterrows():
        ev = mit.apply(
            src_ip=str(row["src_ip"]),
            action=str(row["recommended_action"]),
            risk_score=int(row["risk_score"]),
            classification=str(row["classification"]),
        )
        ss.alerts.insert(0, {
            "time": ev.iso_time, "src_ip": ev.src_ip, "risk": ev.risk_score,
            "action": ev.action, "mode": ev.mode,
        })
    ss.alerts = ss.alerts[:30]


def main():
    _init_state()
    cfg, detector, mit = _load()

    st.title("🛡️ ML-Based DDoS Detection — Cloud Networks")
    st.caption("Flow-level detection with Random Forest / XGBoost / Isolation Forest, "
               "a threshold baseline, and controlled, logged mitigation.")

    if not detector.available:
        st.error("No trained models found. Run `python -m ddos.train` first "
                 "(from the src/ directory or with PYTHONPATH=src).")
        st.stop()

    # ---- Sidebar controls ----
    with st.sidebar:
        st.header("Controls")
        model = st.selectbox("Detection model", detector.available,
                             index=detector.available.index("XGBoost")
                             if "XGBoost" in detector.available else 0)
        st.session_state.phase = st.radio(
            "Traffic phase (demo)", ["normal", "surge"],
            index=0 if st.session_state.phase == "normal" else 1,
            help="Normal = baseline traffic. Surge = authorised test-traffic burst.",
        )
        st.session_state.live_capture = st.checkbox(
            "Use live TShark capture", value=False,
            disabled=not tshark_available(),
            help="Available on the EC2 host with capture privileges.",
        )
        if tshark_available() and st.session_state.live_capture:
            st.session_state.iface = st.text_input("Interface", value="eth0")

        c1, c2 = st.columns(2)
        if c1.button("▶ Step", use_container_width=True):
            _step(detector, mit, model, cfg)
        auto = c2.toggle("Auto", value=st.session_state.running)
        st.session_state.running = auto
        if st.button("↺ Reset", use_container_width=True):
            for k in ("flows", "timeline", "alerts", "tick"):
                st.session_state[k] = pd.DataFrame() if k == "flows" else ([] if k != "tick" else 0)
            st.rerun()

    # ---- KPI row ----
    flows = st.session_state.flows
    k1, k2, k3, k4 = st.columns(4)
    if not flows.empty:
        n = len(flows)
        ddos = int((flows["classification"] == "DDoS").sum())
        susp = int((flows["classification"] == "SUSPICIOUS").sum())
        avg_risk = float(flows["risk_score"].mean())
        k1.metric("Flows this window", n)
        k2.metric("DDoS flows", ddos, delta=f"{100*ddos/n:.0f}%")
        k3.metric("Suspicious flows", susp)
        k4.metric("Avg risk score", f"{avg_risk:.0f}/100")
    else:
        for k, lbl in zip((k1, k2, k3, k4),
                          ("Flows this window", "DDoS flows", "Suspicious flows", "Avg risk score")):
            k.metric(lbl, "—")

    # ---- Charts ----
    left, right = st.columns([1.1, 1])
    with left:
        st.subheader("Detection timeline")
        st.altair_chart(_timeline_chart(st.session_state.timeline), use_container_width=True)
    with right:
        st.subheader("Risk vs packet rate")
        st.altair_chart(_risk_scatter(flows), use_container_width=True)

    # ---- Alerts + flow table ----
    a, b = st.columns([1, 1.4])
    with a:
        st.subheader("🚨 Alerts & mitigation")
        if st.session_state.alerts:
            adf = pd.DataFrame(st.session_state.alerts)
            st.dataframe(adf, use_container_width=True, hide_index=True, height=300)
        else:
            st.info("No alerts yet. Switch to **surge** and press **Step**.")
    with b:
        st.subheader("Scored flows (current window)")
        if not flows.empty:
            show = flows[["src_ip", "classification", "risk_score", "probability",
                          "recommended_action", "packet_rate", "byte_rate",
                          "syn_ack_ratio", "conn_frequency"]].copy()
            st.dataframe(show, use_container_width=True, hide_index=True, height=300)
        else:
            st.info("Press **Step** to capture and score a window of flows.")

    # ---- Model comparison (from evaluate.py) ----
    st.divider()
    st.subheader("Model comparison (held-out test set)")
    metrics = _metrics_json(cfg)
    if metrics:
        rows = []
        for name, m in metrics["models"].items():
            rows.append({
                "Model": name,
                "Accuracy": m["accuracy"], "Precision": m["precision"],
                "Recall": m["recall"], "F1": m["f1"],
                "False-positive rate": m["false_positive_rate"],
                "Latency (ms/flow)": m["detection_latency_ms"],
            })
        mdf = pd.DataFrame(rows)
        st.dataframe(
            mdf.style.format({
                "Accuracy": "{:.3f}", "Precision": "{:.3f}", "Recall": "{:.3f}",
                "F1": "{:.3f}", "False-positive rate": "{:.3f}",
                "Latency (ms/flow)": "{:.4f}",
            }),
            use_container_width=True, hide_index=True,
        )
        f1_long = mdf.melt("Model", value_vars=["Precision", "Recall", "F1"],
                           var_name="metric", value_name="value")
        chart = (
            alt.Chart(f1_long)
            .mark_bar()
            .encode(
                x=alt.X("Model:N", title=None),
                y=alt.Y("value:Q", title="Score", scale=alt.Scale(domain=[0, 1])),
                color=alt.Color("metric:N",
                                scale=alt.Scale(domain=["Precision", "Recall", "F1"],
                                                range=[PALETTE["blue"], PALETTE["orange"], PALETTE["aqua"]])),
                xOffset="metric:N",
                tooltip=["Model", "metric", "value"],
            )
            .properties(height=300)
        )
        st.altair_chart(chart, use_container_width=True)
    else:
        st.info("Run `python -m ddos.evaluate` to populate the model comparison.")

    # Auto-advance loop.
    if st.session_state.running:
        _step(detector, mit, model, cfg)
        time.sleep(1.2)
        st.rerun()


if __name__ == "__main__":
    main()
