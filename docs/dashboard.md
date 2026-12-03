# The dashboard

In a Codespace it starts by itself on port 8501 (locally: `make dashboard`,
http://localhost:8501). It is a Flask JSON API (`webdash/app.py`,
`webdash/pages_api.py`) with a plain HTML/CSS/JS front end and Chart.js, with
one script per page in `webdash/static/js/`.

**Every graph on the Live Detection page refreshes once a second.** Each second
the page asks the server for the next window: one second of synthetic or live
traffic, or the next recorded window(s) of a PCAP replay. Job progress on the
other pages (PCAP processing, training, profiling) is also polled every second.

## The six pages

| Page | What it does |
|---|---|
| **Live Detection** | One continuous traffic stream with a **Launch DDoS attack** button, on synthetic, live (TShark) or PCAP-replay traffic |
| **PCAP Analysis** | Upload a `.pcap` / `.pcapng` (≤ 200 MB). It is split into 1 s windows (2, 5 or 10 s optional), scored and summarised (protocols, services, top talkers, flagged sources), and can be replayed in Live Detection at 1× (real time: with 1 s windows, one window a second), 5× or max (10 windows a second) speed. These are predictions only: a PCAP has no ground truth |
| **Dataset Manager** | List, upload (≤ 500 MB) and profile CSV datasets: rows, labels, duplicates, missing and infinite values, the protocol values found, the feature-availability grid and the label mapping. Check whether datasets can be combined, and export the processed CSV |
| **Model Training** | Choose datasets, target, combine strategy and, per model, hold-out ratio (80:20 / 75:25 / 70:30) or 5-fold CV, and the split type. Runs in the background with progress. Every run becomes a new registry version, which can be activated |
| **Model Comparison** | Final-test table with CV mean ± std, quality / error / speed charts, ROC and PR curves (log or linear scale), confusion matrices |
| **Reports** | Download the benchmark (CSV / JSON), the session report, the mitigation audit log and each training run, or open a printable HTML summary |

## Live Detection: the six-step demo

1. **Target environment**: choose Banking, Healthcare or Military. This only
   changes the service names, ports and IP ranges of the simulated traffic.
2. **ML model**: choose one of the 10 models or the ensemble.
3. **▶ Start traffic**: a continuous stream of normal flows, 32–44 per second.
   These are real benign CIC-DDoS2019 flows from the hold-out set, re-addressed
   to the chosen environment's services (`10.x` addresses). The banner stays green.
4. **⚡ Launch DDoS attack**: choose a scenario first (SYN, UDP, ICMP or HTTP
   flood). Attack flows from `203.0.113.x` and `198.51.100.x` (address ranges
   reserved for documentation, RFC 5737) are added on top. They ramp up over
   four seconds: 15 → 40 → 70 → 100 flows.
5. **Observe**: the banner, counters, timeline, protocol and service charts,
   the flows table (click a row to see its 28 feature values) and the alerts
   table update every window. Every alert gets a dry-run mitigation action.
6. **■ Stop attack**: the injected traffic ramps down (100 → 40 → 0) and the
   banner returns to green once the model stops seeing attack flows.

**The banner comes only from the model's classifications.** The button only
adds traffic, so a weak model visibly misses the attack.

| Banner | When |
|---|---|
| Grey: stopped | traffic is paused |
| Green: all clear | every flow in the window classified BENIGN |
| Amber: suspicious | any SUSPICIOUS flow, or DDoS flows below the red level |
| Red: DDoS attack detected | **≥ 3 flows** classified DDoS **and** they are **≥ 5 %** of the window |

A flow is **DDoS** when the model's attack probability is ≥ 0.80 and
**SUSPICIOUS** at 0.50–0.80 (`risk` in `config/config.yaml`). The recommended
action is BLOCK at ≥ 0.90, RATE_LIMIT at 0.50–0.90 and MONITOR below. The
two-part red rule stops a single stray false positive from turning the banner red.

## Traffic sources

| Source | What feeds the models | Notes |
|---|---|---|
| **Synthetic** | Real benign hold-out flows plus injected attack flows | The default. Works everywhere, including Codespaces |
| **Live (TShark)** | Packets captured on an interface (`eth0` in a Codespace, `en0` on a Mac). One TShark process keeps running; every second the packets since the previous second become flows | Needs TShark and capture permission. A quiet second is an empty window, not an error. Injected attack flows can be added on top and are always labelled *simulated* |
| **PCAP replay** | Windows from a file analysed on the PCAP Analysis page | The attack button is disabled: recorded traffic is not altered |

Every flow carries its origin (`synthetic-normal`, `injected-attack`, `captured`
or `pcap`). The origin is shown in the flows table and is **never** a model input.

**Capture permission:**
- **macOS:** install Wireshark and run the *Install ChmodBPF* package from its
  disk image, then restart the dashboard.
- **Codespaces:** the setup script installs TShark and gives `dumpcap` the
  capture capabilities, and the container is started with `NET_RAW`/`NET_ADMIN`,
  so it works without root. A Codespace only sees its own traffic (`eth0`).

Without permission, the Live source shows TShark's error message and the other
sources keep working.

## Industry profiles

These are **isolated lab simulations**. No real bank, hospital or defence network
is involved. A profile decides only which services the simulated traffic is
addressed to and which attacks can be launched (`config/profiles.yaml`).

| Profile | Services (protocol/port) |
|---|---|
| **Banking** | Online banking portal (TCP 443), payment gateway (TCP 8443), UPI transaction API (TCP 9443), authentication (TCP 636), public website (TCP 80), DNS (UDP 53) |
| **Healthcare** | Hospital management portal (TCP 443), patient information system HL7 (TCP 2575), telemedicine media (UDP 3478), medical IoT MQTT (TCP 8883), DICOM imaging (TCP 104), staff web (TCP 80), DNS (UDP 53) |
| **Military** | Command-and-control messaging (TCP 8443), secure comms IPsec (UDP 4500), surveillance stream (UDP 5004), SNMP monitoring (UDP 161), operations portal (TCP 443), DNS (UDP 53) |

Service names come from the port. HTTPS is identified **by port only**:
encrypted content is never inspected. Ports and service names are not model
features, so a model cannot learn which industry a flow belongs to.

## Attack scenarios

| Scenario | Protocol | Source of the flows | In the training data? |
|---|---|---|---|
| TCP SYN flood | TCP | Replays real SYN-flood flows from the hold-out set (CIC-DDoS2019 and the lab captures) | Yes |
| UDP flood | UDP | Replays real `UDP`, `DrDoS_UDP`, `UDP-lag` and lab UDP-flood flows | Yes |
| ICMP flood | ICMP | Replays real lab ICMP-flood flows | Yes, from the lab captures |
| HTTP request flood | TCP | Replays real CIC-IDS2017 HTTP (LOIC) DDoS flows | Yes, from CIC-IDS2017 |

With the default training mix every scenario is a trained attack, caught at
99–100 % by the tree models, KNN and SVM ([results.md](results.md)). A scenario
whose attack family is missing from the training data (for example ICMP and
HTTP after training on CIC-DDoS2019 alone) is instead generated packet by
packet, turned into flows by the live extractor and marked **unseen**.

What the CIC-DDoS2019-only models did with those unseen attacks: the share of
injected flows classified **DDoS** at full attack level, from one measured run.

| Model | ICMP flood | HTTP flood |
|---|---|---|
| Logistic Regression | 95 % | 0 % |
| XGBoost | 60 % | 0 % (7 % suspicious) |
| LightGBM | 57 % | 9 % |
| Random Forest | 0 % (45 % suspicious) | 0 % |
| Decision Tree | 0 % | 0 % |
| Isolation Forest | 11 % (91 % flagged) | 0 % (**84 % flagged suspicious**) |

Supervised models only know the attacks they were trained on. The HTTP flood
looks like many short, normal web requests, and every supervised model lets it
through. The anomaly detector (Isolation Forest) is the only one that notices
it. The table for every model is in [results.md](results.md). Adding the lab
captures and CIC-IDS2017 to the training mix (the default now) closed this gap
for ICMP and HTTP floods; an attack missing from every dataset would still get
through.

Good follow-ups for an evaluator:
- Switch to **Isolation Forest** and launch a SYN flood. It marks most flows
  *suspicious* (amber) but rarely *DDoS*, because it only knows what normal
  looks like.
- Launch the **ICMP** or **HTTP flood** and compare models (train on
  CIC-DDoS2019 alone first to see them as unseen attacks).
- Open **Model Comparison** for the ROC and precision-recall curves.
