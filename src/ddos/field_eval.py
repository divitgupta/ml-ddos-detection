"""Real-capture check: score models on recorded packet captures, exactly as live mode does.

The benchmark's hold-out test comes from the same CSV datasets as the training data.
This check instead reads the bundled PCAP files with TShark, cuts them into 1-second
windows and builds flows with the same extractor as Live capture, so it measures
what the dashboard will actually see:

  * lab test floods   data/pcaps/lab/test_*.pcap, recorded separately from the
                      training recording (train only uses lab-ddos-captures-train).
                      Labelled by address: the testbed's attackers are 10.0.0.7-9,
                      the ICMP flood comes from spoofed 10.10.0.0/16 sources;
                      everything else (10.0.0.1-6) is normal traffic.
  * benign captures   benign_control.pcap and the Dridex / Ursnif infection traffic:
                      malware, but not DDoS, so every flow flagged DDoS is a false alarm.
  * reflection        amp.* amplification captures: attack traffic without per-flow
                      labels; reported as the share of flows flagged.

Run:  python -m ddos.field_eval        (refreshes benchmark.json for the active models)
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from .capture import tshark_available
from .config import load_config
from .pcap_processor import PcapJob, process_capture

WINDOW_SECONDS = 1.0                         # the live page's window
LAB_ATTACKERS = {"10.0.0.7", "10.0.0.8", "10.0.0.9"}
LAB_SPOOFED_PREFIX = "10.10."               # ICMP flood sources
LAB_FLOODS = {"syn": "SYN flood", "lowrate": "Low-rate SYN flood", "udp": "UDP flood", "icmp": "ICMP flood"}
CACHE_VERSION = 2                            # bump when the extractor's output changes


@dataclass
class Capture:
    key: str
    group: str                               # lab | benign | reflection
    label: str
    path: Path


def captures(pcap_dir: Path) -> list[Capture]:
    out = [Capture(k, "lab", v, pcap_dir / "lab" / f"test_{k}.pcap") for k, v in LAB_FLOODS.items()]
    benign = [pcap_dir / "benign_control.pcap"] + sorted((pcap_dir / "malware").glob("*/*.pcap"))
    out += [Capture(p.stem, "benign", p.stem, p) for p in benign]
    out += [Capture(p.stem, "reflection", p.stem.removeprefix("amp."), p)
            for p in sorted((pcap_dir / "reflection").glob("*.pcap"))]
    return [c for c in out if c.path.exists()]


def lab_is_attack(src: str, dst: str) -> bool:
    ends = (str(src), str(dst))
    return any(a in LAB_ATTACKERS or a.startswith(LAB_SPOOFED_PREFIX) for a in ends)


def capture_flows(cap: Capture, cache_dir: Path | None) -> pd.DataFrame:
    """Flows of one capture (1-second windows), cached by file size and mtime."""
    st = cap.path.stat()
    cache = None
    if cache_dir is not None:
        cache = cache_dir / f"{cap.path.stem}-{st.st_size}-{int(st.st_mtime)}-v{CACHE_VERSION}.pkl"
        if cache.exists():
            return pd.read_pickle(cache)
    job = PcapJob(id="field", filename=cap.path.name, path=str(cap.path), window_seconds=WINDOW_SECONDS)
    process_capture(job)
    if job.status != "done":
        raise RuntimeError(f"{cap.path.name}: {job.error}")
    df = pd.DataFrame([f for w in job.windows for f in w["flows"]])
    if cap.group == "lab" and len(df):
        df["is_attack"] = [lab_is_attack(s, d) for s, d in zip(df["src_ip"], df["dst_ip"])]
    if cache is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        df.to_pickle(cache)
    return df


def _rate(hit: int, n: int) -> float | None:
    return round(hit / n, 4) if n else None


def evaluate_models(predictor, models: list[str], pcap_dir: Path,
                    cache_dir: Path | None = None) -> dict:
    """Detection and false-alarm rates of `models` on the bundled captures."""
    if not tshark_available():
        return {"available": False, "reason": "TShark is not installed, so captures cannot be read."}
    caps = captures(pcap_dir)
    if not caps:
        return {"available": False, "reason": f"No bundled captures found in {pcap_dir}."}
    flows = {c.key: capture_flows(c, cache_dir) for c in caps}
    out = {"available": True, "window_seconds": WINDOW_SECONDS, "captures": [], "models": {}}
    for c in caps:
        df = flows[c.key]
        info = {"key": c.key, "group": c.group, "label": c.label, "file": c.path.name, "flows": int(len(df))}
        if c.group == "lab" and len(df):
            info["attack_flows"] = int(df["is_attack"].sum())
        out["captures"].append(info)

    for m in models:
        res = {"lab": {}, "benign": {}, "reflection": {}}
        lab_att = lab_det = lab_ben = lab_fa = 0
        ben_n = ben_fa = 0
        for c in caps:
            df = flows[c.key]
            if not len(df):
                continue
            ddos = predictor.predict(df, m, attack_type=False).flows["classification"].eq("DDoS").to_numpy()
            if c.group == "lab":
                att = df["is_attack"].to_numpy(dtype=bool)
                det, fa = int(ddos[att].sum()), int(ddos[~att].sum())
                res["lab"][c.key] = {"detection_rate": _rate(det, int(att.sum())),
                                     "false_alarm_rate": _rate(fa, int((~att).sum()))}
                lab_att, lab_det = lab_att + int(att.sum()), lab_det + det
                lab_ben, lab_fa = lab_ben + int((~att).sum()), lab_fa + fa
            elif c.group == "benign":
                fa = int(ddos.sum())
                res["benign"][c.key] = {"false_alarm_rate": _rate(fa, len(df)), "flagged": fa}
                ben_n, ben_fa = ben_n + len(df), ben_fa + fa
            else:
                res["reflection"][c.key] = {"flagged_rate": _rate(int(ddos.sum()), len(df))}
        refl = [v["flagged_rate"] for v in res["reflection"].values() if v["flagged_rate"] is not None]
        res["summary"] = {
            "lab_detection_rate": _rate(lab_det, lab_att),
            "lab_false_alarm_rate": _rate(lab_fa, lab_ben),
            "benign_false_alarm_rate": _rate(ben_fa, ben_n),
            "benign_flows": ben_n,
            "reflection_flagged_mean": round(float(np.mean(refl)), 4) if refl else None,
        }
        out["models"][m] = res
    return out


def main() -> None:
    from .predictor import Predictor

    ap = argparse.ArgumentParser(description="Score the active models on the bundled packet captures.")
    ap.add_argument("--models", help="comma-separated subset (default: every active model)")
    ap.add_argument("--no-save", action="store_true", help="print only; do not update benchmark.json")
    args = ap.parse_args()
    cfg = load_config()
    root = cfg.paths.data_raw.parent
    pred = Predictor(cfg.paths.artifacts)
    names = [m["id"] for m in pred.models() if not m["legacy"]]
    if args.models:
        names = [m.strip() for m in args.models.split(",") if m.strip()]
    res = evaluate_models(pred, names, root / "pcaps", cfg.paths.data_processed / "field_flows")
    if not res["available"]:
        raise SystemExit(res["reason"])
    print(f"{'Model':<20}{'lab detect':>11}{'lab false':>11}{'benign false':>14}{'reflection':>12}")
    for m, r in res["models"].items():
        s = r["summary"]
        cells = [s["lab_detection_rate"], s["lab_false_alarm_rate"], s["benign_false_alarm_rate"],
                 s["reflection_flagged_mean"]]
        print(f"{m:<20}" + "".join(f"{(f'{v:.1%}' if v is not None else '—'):>{w}}"
                                   for v, w in zip(cells, (11, 11, 14, 12))))
    path = cfg.paths.artifacts / "benchmark.json"
    if not args.no_save and path.exists():
        bench = json.loads(path.read_text())
        bench["field_check"] = res
        path.write_text(json.dumps(bench, indent=2))
        print(f"saved to {path}")


if __name__ == "__main__":
    main()
