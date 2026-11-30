"""Live capture + detection loop that runs on the EC2 host.

Each window:
  1. capture flows with TShark (or simulate if capture is unavailable),
  2. score them with the detector,
  3. log a controlled mitigation action for high-risk source IPs,
  4. publish per-window metrics to CloudWatch.

Run:  python -m ddos.live --interface eth0 --window 5
Runs forever; stop with Ctrl-C or `systemctl stop ddos-detector`.
"""

from __future__ import annotations

import argparse
import time

from . import cloud_sync
from .capture import capture_window, next_window, tshark_available
from .config import load_config
from .detector import Detector
from .mitigation import MitigationController


def run(interface: str, window: float, model: str, simulate: bool) -> None:
    cfg = load_config()
    cfg.paths.ensure()
    detector = Detector(cfg, model_name=model)
    mit = MitigationController(cfg.paths.artifacts / "mitigation_log.jsonl")

    use_sim = simulate or not tshark_available()
    print(f"[live] model={model} interface={interface} window={window}s "
          f"source={'simulation' if use_sim else 'tshark'}")

    phase_toggle = 0.0
    while True:
        try:
            if use_sim:
                # Alternate quiet / surge every ~6 windows so a long-running demo
                # shows both benign and attack traffic without manual input.
                phase_toggle += 1
                frac = 0.5 if int(phase_toggle) % 12 >= 6 else 0.0
                flows = next_window(n_flows=40, attack_fraction=frac)
            else:
                try:
                    flows = capture_window(interface=interface, window_seconds=window)
                except RuntimeError as e:
                    # e.g. a wrong interface name or no capture permission: report it
                    # and keep trying instead of crash-looping the systemd service.
                    print(f"[live] capture failed on {interface}: {e}", flush=True)
                    time.sleep(window)
                    continue
                if "src_ip" not in flows:
                    flows.insert(0, "src_ip", "unknown")

            if flows.empty:
                time.sleep(window)
                continue

            scored = detector.assess_batch(flows, model_name=model)
            counts = scored["classification"].value_counts().to_dict()
            benign = int(counts.get("BENIGN", 0))
            susp = int(counts.get("SUSPICIOUS", 0))
            ddos = int(counts.get("DDoS", 0))
            mean_risk = float(scored["risk_score"].mean())

            for _, row in scored[scored["classification"] == "DDoS"] \
                    .sort_values("risk_score", ascending=False).head(5).iterrows():
                mit.apply(
                    src_ip=str(row["src_ip"]),
                    action=str(row["recommended_action"]),
                    risk_score=int(row["risk_score"]),
                    classification=str(row["classification"]),
                )

            sent = cloud_sync.put_window_metrics(benign, susp, ddos, mean_risk)
            print(f"[live] flows={len(scored)} benign={benign} suspicious={susp} "
                  f"ddos={ddos} mean_risk={mean_risk:.1f} cloudwatch={'ok' if sent else 'off'}",
                  flush=True)

            if not use_sim:
                time.sleep(0.1)  # capture already blocked for `window` seconds
            else:
                time.sleep(window)
        except KeyboardInterrupt:
            print("\n[live] stopped.")
            break
        except Exception as e:  # keep the loop alive on transient errors
            print(f"[live] error: {e}", flush=True)
            time.sleep(window)


def main():
    ap = argparse.ArgumentParser(description="Live DDoS detection loop.")
    ap.add_argument("--interface", default="eth0")
    ap.add_argument("--window", type=float, default=5.0)
    ap.add_argument("--model", default="XGBoost")
    ap.add_argument("--simulate", action="store_true", help="force simulated traffic")
    args = ap.parse_args()
    run(args.interface, args.window, args.model, args.simulate)


if __name__ == "__main__":
    main()
