# Demo runbook

The demonstration follows the order in the synopsis:

> normal traffic → a controlled attack → ML detection with an alert → a logged
> mitigation action → a comparison with the threshold baseline.

It runs in **GitHub Codespaces**. Every graph on the Live Detection page
refreshes once a second.

---

## Before the session (once, about 10 minutes)

1. On GitHub: **Code ▸ Codespaces ▸ ⋯ ▸ New with options**. Pick the branch
   `main`, the region closest to you (*Southeast Asia* from India) and a
   2-core machine, then **Create codespace**.
2. Wait for setup to finish. It installs the requirements and TShark and trains
   the models, then starts the dashboard. The terminal ends with *Setup
   complete* and *Dashboard running on port 8501*.
3. The dashboard opens in a new browser tab. If it doesn't: **Ports** tab ▸
   *DDoS dashboard (8501)* ▸ 🌐 *Open in Browser*.

On the day, open the same Codespace again from **Code ▸ Codespaces**. It resumes
in about a minute, and the dashboard starts by itself. A stopped Codespace keeps
its trained models.

If the dashboard ever stops: `bash .devcontainer/start-dashboard.sh`.

## A. The main demo (about 10 minutes)

### The six steps (Live Detection page)

1. **Target environment → Banking.** Explain that the profile only renames the
   simulated services (online banking portal, payment gateway, UPI API, DNS…)
   and IP ranges. It is a lab simulation, not a real bank.
2. **ML model → XGBoost** (or *Ensemble*). Mention that there are 10 models plus
   the ensemble, all on the same 28 features.
3. **▶ Start traffic.** Normal flows (32–44 per second) are real benign
   CIC-DDoS2019 flows from the test set. The banner is green, the timeline is
   flat and there are no alerts. Click a row in the flows table to show its 28
   feature values.
4. **Attack scenario → TCP SYN flood, then ⚡ Launch DDoS attack.** Attack flows
   from `203.0.113.x` and `198.51.100.x` (documentation-only address ranges)
   are added and ramp up 15 → 40 → 70 → 100 per second. Say
   clearly that the button only *adds traffic*. Whether it is detected is
   decided by the model.
5. **Observe.** Within a second or two the banner turns red ("DDoS attack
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
- **Real-capture check (Model Comparison page).** The table under the
  per-family recall: recorded lab floods, read from packets exactly as Live mode
  reads them, caught at 99–100 % by the Ensemble and XGBoost, with about 1 %
  false alarms on benign and malware captures. Trained on CIC-DDoS2019 alone, the
  same models caught 0 % of those floods despite F1 0.999 on their own test set.
- **Real packets on Live Detection.** On PCAP Analysis, process
  `lab/test_syn.pcap` (or `test_icmp.pcap`) and replay it in Live: the banner
  turns red from the model's predictions on real recorded packets. (A flood
  with `hping3` on `lo` is not a valid test: loopback timings exist in no
  training dataset; see [results.md](results.md).)
- **Weak model.** Choose **Naive Bayes** with a SYN flood: it misses most of
  it. The banner follows the model, not the button.

### Optional extras

- **PCAP Analysis.** Record a short capture in the Codespace terminal:
  ```bash
  tshark -i eth0 -a duration:30 -w demo.pcapng
  ```
  Download it (right-click in the Explorer ▸ *Download*) and upload it on the
  PCAP Analysis page with 1 s windows, or upload any `.pcap` you have. Show the
  protocol and service mix, the top talkers and the predictions (there is no
  ground truth for a capture). Then **▶ Replay in Live Detection**: 1× is real
  time (one window a second), 5× and *max* replay faster.
- **More datasets.** Drag a CSV (e.g. CIC-IDS2017 `friday.csv`) from your
  computer onto `data/raw/` in the Codespace's Explorer, then **↻ Refresh** and
  **Re-profile** on the Dataset Manager page.
- **Dataset Manager.** Show the profile of the CIC-DDoS2019 sample: duplicates,
  the protocol values (6, 17, 0, and no ICMP), the 28-feature availability grid
  and the label mapping.
- **Model Training.** Show the per-model hold-out ratio and 5-fold CV options
  and explain that the final test set is split off first.
- **Reports.** Download the benchmark CSV and open the printable summary.

## B. Live capture in the Codespace

1. Traffic source → **Live (TShark)**. The interface is filled in (`eth0`).
2. **▶ Start traffic.** These are the Codespace's own real packets (the
   dashboard's traffic, VS Code), captured by one TShark process and scored one
   second at a time. Expect a handful of benign flows per second.
3. **⚡ Launch DDoS attack.** Simulated attack flows are added on top of the
   captured ones and are labelled *simulated* in the flows table. Real attack
   traffic is never sent.
4. **■ Stop attack**, then **Reset** (Reset also stops the capture).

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
- **Controlled by design.** Mitigation is dry-run and logged, attack traffic is
  simulated and never sent on a network, and the industry profiles protect no
  real system.
- **Why Codespaces.** One click gives every examiner the same cloud host (an
  Azure container) with the code, TShark and trained models, and no servers,
  keys or bills to manage.
