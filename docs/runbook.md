# Demo runbook

The demonstration follows the order in the synopsis:

> normal traffic → a controlled attack → ML detection with an alert → a logged
> mitigation action → a comparison with the threshold baseline.

There are two variants: a **laptop** demo (no AWS, the one to rehearse) and the
**AWS** demo.

---

## A. Laptop demo (about 10 minutes, no cloud)

Before the session:
```bash
make dashboard        # http://localhost:8501
```
If `artifacts/models/registry.json` is missing, run `make train-all` first
(a few minutes).

### The six steps (Live Detection page)

1. **Target environment → Banking.** Explain that the profile only renames the
   simulated services (online banking portal, payment gateway, UPI API, DNS…)
   and IP ranges. It is a lab simulation, not a real bank.
2. **ML model → XGBoost** (or *Ensemble*). Mention that there are 10 models plus
   the ensemble, all on the same 28 features.
3. **▶ Start traffic.** Normal flows (32–44 per window) are real benign
   CIC-DDoS2019 flows from the test set. The banner is green, the timeline is
   flat and there are no alerts. Click a row in the flows table to show its 28
   feature values.
4. **Attack scenario → TCP SYN flood, then ⚡ Launch DDoS attack.** Attack flows
   from `203.0.113.x` and `198.51.100.x` (documentation-only address ranges)
   are added and ramp up 15 → 40 → 70 → 100 per window. Say
   clearly that the button only *adds traffic*. Whether it is detected is
   decided by the model.
5. **Observe.** Within one or two windows the banner turns red ("DDoS attack
   detected": ≥ 3 DDoS flows and ≥ 5 % of the window). The counters, the
   timeline's attack band, the protocol and service charts and the alerts table
   fill up. Each alert shows the attacker IP, its risk score and a **dry-run**
   action (RATE_LIMIT / BLOCK). Show the audit trail:
   ```bash
   tail -n 5 artifacts/mitigation_log.jsonl
   ```
6. **■ Stop attack.** The injected traffic ramps down and the banner returns to
   green.

### Then show what makes it more than a classifier

- **Baseline comparison (Model Comparison page).** The threshold rules catch 41 %
  of attack flows and flag 14.6 % of benign flows. The tree models, KNN, SVM
  and Logistic Regression are all above 99.5 % recall with under 0.4 % false
  alarms. Point at the SYN / UDP / TFTP
  rows of the per-family table in [results.md](results.md).
- **ROC and PR curves.** Use the log scale: all strong models sit in the
  top-left corner, and the differences are in the 0.01–1 % false-alarm range.
- **An unseen attack.** Back on Live Detection, choose **HTTP request flood**
  and launch it with XGBoost: almost nothing is flagged, because there are no
  HTTP floods in the training data. Switch to **Isolation Forest** and launch
  it again: most flows turn amber (*suspicious*). This is the honest limit of
  supervised learning, and why an anomaly detector is kept alongside it.
- **Weak model.** Choose **Naive Bayes** with a SYN flood: it misses most of
  it. The banner follows the model, not the button.

### Optional extras

- **PCAP Analysis.** Record a short capture (needs Wireshark's ChmodBPF on macOS):
  ```bash
  tshark -i en0 -a duration:30 -w demo.pcapng
  ```
  Upload it on the PCAP Analysis page. Show the protocol and service mix, the
  top talkers and the predictions (there is no ground truth for a capture).
  Then **▶ Replay in Live Detection** at 5×.
- **Dataset Manager.** Show the profile of the CIC-DDoS2019 sample: duplicates,
  the protocol values (6, 17, 0, and no ICMP), the 28-feature availability grid
  and the label mapping.
- **Model Training.** Show the per-model hold-out ratio and 5-fold CV options
  and explain that the final test set is split off first.
- **Reports.** Download the benchmark CSV and open the printable summary.

## B. AWS demo

Prerequisites: deployed with [DEPLOY.md](DEPLOY.md). You have the `public_ip`
and your `.pem` key. The web app, the dashboard and the detector service are
already running on the host.

1. **Show the service.** Open `http://<public_ip>:8000/`, the monitored web app.
2. **Show the dashboard.** Open `http://<public_ip>:8501/`. Run the six steps of
   part A on the **Synthetic** source. This works the same in the cloud.
3. **Live capture on the host.** Traffic source → **Live (TShark)**, interface
   `eth0`, then **▶ Start traffic**. These are the host's real flows.
4. **Normal load** from your own machine:
   ```bash
   python tools/traffic_gen.py --url http://<public_ip>:8000/ --mode normal --duration 30 --yes
   ```
5. **Controlled surge** (authorised, against your own host only):
   ```bash
   python tools/traffic_gen.py --url http://<public_ip>:8000/ --mode surge --duration 30 --yes
   ```
   The surge is HTTP load, an attack type the CIC-DDoS2019 models have not seen.
   Report what the model actually says: supervised models may classify few
   flows as DDoS, and Isolation Forest is more likely to flag them. To show
   detection on live traffic, keep the Live source and press **⚡ Launch DDoS
   attack**. Simulated SYN or UDP flood flows are added on top of the captured
   flows and are labelled *simulated* in the flows table.
6. **CloudWatch.** The `ddos-detector` service scores the host's traffic every
   5 s and publishes `DDoSFlowsPerWindow`. Show the CloudWatch dashboard
   `ml-ddos-detection-dashboard` and the alarm `…-ddos-detected`.
7. **Logged mitigation.** On the host:
   ```bash
   ssh -i <key>.pem ec2-user@<public_ip> 'tail -n 20 /opt/ddos/artifacts/mitigation_log.jsonl'
   ```
   The same log streams to the CloudWatch `mitigation` log stream.
8. **Tear down** (important, this stops billing):
   ```bash
   cd infra && terraform destroy
   ```

## Talking points (for the viva)

- **One stream, honest detection.** There is no Normal / Surge / Extreme switch.
  The attack button adds flows, and the banner, counters and mitigation come
  only from the model's predictions. Simulated flows are always labelled as
  simulated.
- **Same features offline and online.** Training data (CICFlowMeter CSVs) and
  live / PCAP packets are converted into the same 28 features, in seconds and
  payload bytes, with the same 1 µs duration floor. See [features.md](features.md).
- **No leakage.** Duplicates are dropped, then the test set is split off
  *first*. The imputer and scaler are fit on training rows only, inside each
  model's pipeline. 5-fold CV runs on the training part only and is used for
  model selection, never reported as the final result.
- **Why ML beats the threshold.** Floods that never cross a per-flow rate limit
  (SYN 15 %, UDP 5 %, TFTP 0.3 % recall for the rules) are caught by combining
  sizes, timing and flags.
- **Supervised vs anomaly.** Supervised models are precise on known attacks and
  blind to new ones (HTTP flood). Isolation Forest, trained on benign traffic
  only, is noisier but flags the unknown.
- **Controlled by design.** Mitigation is dry-run and logged. The load tool is
  rate- and duration-capped and must only target your own server. The industry
  profiles are simulations and protect no real system.
