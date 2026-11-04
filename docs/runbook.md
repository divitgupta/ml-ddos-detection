# Demo runbook

The demonstration runs in the order the synopsis specifies:

> normal traffic → a controlled surge of test traffic → ML detection with an
> alert → a logged mitigation action → a comparison with the threshold baseline.

Two variants below: a **laptop** demo (no AWS) and the **AWS** demo.

---

## A. Laptop demo (5 minutes, no cloud)

Terminal 1 — the monitored web service:
```bash
make webapp
```

Terminal 2 — the dashboard:
```bash
make dashboard        # http://localhost:8501
```

Then, on screen:

1. **Normal traffic.** Leave the phase on **normal**, press **Step** two or three
   times. Flows are classified BENIGN; the timeline stays green; no alerts.
   (Optionally, Terminal 3: `python tools/traffic_gen.py --mode normal --duration 20`.)
2. **Controlled surge.** Switch **Traffic phase → surge**, press **Step** (or
   toggle **Auto**). DDoS flows appear; the KPI and timeline jump.
3. **ML detection + alert.** The "Alerts & mitigation" table fills with the
   offending source IPs, their risk score and the chosen action.
4. **Logged mitigation.** Each alert is written to
   `artifacts/mitigation_log.jsonl` (dry-run: the exact `iptables` rule is
   recorded, not executed). `cat artifacts/mitigation_log.jsonl` to show the audit trail.
5. **Baseline comparison.** Scroll to **Model comparison**. Point out the
   threshold baseline's false-positive rate (~0.25) and low HTTP-flood recall
   versus the ML models.

## B. AWS demo

Prereqs: deployed per [../infra/README.md](../infra/README.md); you have the
`public_ip` and your `.pem`. The detector service is already running on the host.

1. **Show the service.** Open `http://<public_ip>:8000/` — the live web app.
2. **Show the dashboard.** Open `http://<public_ip>:8501/`.
3. **Normal traffic.** From your second machine, send a gentle load:
   ```bash
   python tools/traffic_gen.py --url http://<public_ip>:8000/ --mode normal --duration 30 --yes
   ```
   The dashboard and CloudWatch show benign flows.
4. **Controlled surge.** (Authorised, against your own host only.)
   ```bash
   python tools/traffic_gen.py --url http://<public_ip>:8000/ --mode surge --duration 30 --yes
   ```
5. **Detection + alert.** The `ddos-detector` service captures the surge, the
   dashboard raises alerts, and the CloudWatch alarm
   `…-ddos-detected` goes into ALARM on the `DDoSFlowsPerWindow` metric.
6. **Logged mitigation.** On the host:
   ```bash
   ssh -i <key>.pem ec2-user@<public_ip> 'tail -n 20 /opt/ddos/artifacts/mitigation_log.jsonl'
   ```
   The same log also streams to the CloudWatch `mitigation` log stream.
7. **Baseline comparison.** Show the model-comparison section of the dashboard,
   or `scripts`-run `python -m ddos.evaluate` on the host.

8. **Tear down** (important — stops billing):
   ```bash
   cd infra && terraform destroy
   ```

## Talking points (for the viva)

- **One pipeline, two modes.** The feature extraction in `capture.py` produces the
  exact schema the models were trained on (`features.py`), so offline and online
  inputs are identical.
- **No leakage.** The scaler is fit on the training split only (`preprocess.py`).
- **Why ML beats the threshold.** Genuine spikes (false positives) and low-and-slow
  attacks (false negatives) — both shown in the per-attack-recall table.
- **Controlled by design.** Mitigation is logged and dry-run; the load tool is
  rate/duration-capped and refuses non-local targets without explicit confirmation.
