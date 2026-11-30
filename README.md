# ML-Based DDoS Detection in Cloud Networks

> Cloud Computing — Elective Project Based Learning · RV College of Engineering, CSE
> Divit Gupta (1RV24CS080) · Garvit Goyal (1RV24CS089) · Dhanush SC (1RV24CS074)
> Staff in charge: Dr Nagaraja G.S

A defensive-security platform that **detects** DDoS traffic flow by flow.
Network traffic (a live capture, a recorded PCAP file or a simulated stream) is
turned into flows with **28 features**. One of **10 machine-learning models**
(or an ensemble) scores every flow. A six-page web dashboard shows the result,
raises alerts and records a **controlled, dry-run** mitigation action. The
whole thing runs on a laptop, in GitHub Codespaces or on AWS EC2.

**The dashboard's attack alert comes only from the model's predictions.** The
"Launch DDoS attack" button adds attack traffic to the stream. Whether that
traffic is detected is up to the selected model, and a weak model visibly misses it.

---

## Why ML and not a threshold

A fixed rule ("alert if packets/s > X") fails two ways. Both are measured here
on real CIC-DDoS2019 flows (final hold-out test, 12,758 flows):

1. **False alarms.** The threshold rules flag **14.6 % of benign flows**. XGBoost
   flags **0.14 %** and the ensemble **0.07 %**.
2. **Missed attacks.** The rules catch only **41 %** of attack flows overall:

| Attack family | Threshold rules | XGBoost | Isolation Forest (no attack labels) |
|---|---|---|---|
| SYN flood | **0.148** | 0.999 | 0.801 |
| UDP flood | **0.051** | 0.999 | 1.000 |
| UDP-lag | **0.104** | 0.993 | 0.625 |
| Reflection: TFTP | **0.003** | 1.000 | 0.998 |
| Reflection: NTP | 0.861 | 0.998 | 0.997 |
| Reflection: LDAP / MSSQL / SNMP | 1.000 | 1.000 | 1.000 |

The models read several features together: packet sizes, timing gaps, flag
counts and both directions of the flow. That is why they catch floods that
never cross a single per-flow rate limit.

## Results: final test on the hold-out set

Hold-out: **20 % stratified**, 12,758 flows that were never used for training or
model selection. Data: 63,789 flows from the CIC-DDoS2019 sample after 6,211
duplicates were dropped, 77.6 % attack. All models use the 28 canonical features.

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | ROC-AUC | Latency (ms/flow) |
|---|---|---|---|---|---|---|---|
| Ensemble (XGB + RF + LGBM) | 0.9990 | 0.9998 | 0.9989 | **0.9993** | 0.0007 | 1.0000 | 0.0048 |
| LightGBM | 0.9987 | 0.9993 | 0.9991 | 0.9992 | 0.0025 | 1.0000 | 0.0022 |
| Random Forest | 0.9986 | 0.9999 | 0.9983 | 0.9991 | **0.0004** | 1.0000 | 0.0021 |
| KNN | 0.9987 | 0.9993 | 0.9990 | 0.9991 | 0.0025 | 0.9993 | 0.0167 |
| XGBoost | 0.9985 | 0.9996 | 0.9985 | 0.9990 | 0.0014 | 1.0000 | 0.0004 |
| Decision Tree | 0.9985 | 0.9996 | 0.9985 | 0.9990 | 0.0014 | 0.9988 | **0.0001** |
| CatBoost | 0.9980 | 0.9999 | 0.9976 | 0.9987 | **0.0004** | 1.0000 | 0.0002 |
| SVM (RBF) | 0.9958 | 0.9991 | 0.9955 | 0.9973 | 0.0032 | 0.9992 | 0.0065 |
| Logistic Regression | 0.9954 | 0.9991 | 0.9950 | 0.9970 | 0.0032 | 0.9980 | 0.0002 |
| Isolation Forest | 0.9522 | 0.9843 | 0.9537 | 0.9687 | 0.0529 | 0.9846 | 0.0043 |
| Gaussian Naive Bayes | 0.8816 | 0.9955 | 0.8513 | 0.9178 | 0.0133 | 0.9577 | 0.0003 |
| *Threshold rules (reference)* | 0.5088 | 0.9069 | 0.4092 | 0.5639 | 0.1457 | 0.6549 | 0.00001 |

- Regenerate with `make train-all`, print with `make benchmark`. The numbers are
  measured, not assumed, and shift slightly with the seed.
- The 5-fold cross-validation scores (used only for model selection), the
  per-family recall and the original `v1-legacy` numbers from the presentation
  deck are in [docs/results.md](docs/results.md).
- The test set is easy for tree models: CIC-DDoS2019 attacks are lab floods
  with very regular sizes and timing. See [Limitations](#limitations).

## The demo, in six steps

`make dashboard`, then open http://localhost:8501 (**Live Detection** page).

1. **Target environment**: choose Banking, Healthcare or Military. This only
   changes the service names, ports and IP ranges of the simulated traffic.
2. **ML model**: choose one of the 10 models or the ensemble.
3. **▶ Start traffic**: a continuous stream of normal flows, 32–44 per window.
   These are real benign CIC-DDoS2019 flows from the hold-out set, re-addressed
   to the chosen environment's services. The banner stays green.
4. **⚡ Launch DDoS attack**: choose a scenario first (SYN, UDP, ICMP or HTTP
   flood). Attack flows from `203.0.113.x` and `198.51.100.x` (address ranges
   reserved for documentation, RFC 5737) are added on top of the normal traffic
   (`10.x`). They ramp up over four windows: 15 → 40 → 70 → 100 flows.
5. **Observe**: the banner, counters, timeline, protocol and service charts,
   the flows table (click a row to see its 28 feature values) and the alerts
   table update every window. Every alert gets a dry-run mitigation action.
6. **■ Stop attack**: the injected traffic ramps down (100 → 40 → 0) and the
   banner returns to green once the model stops seeing attack flows.

**Banner rules.** The banner is computed from the model's classifications only:

| Banner | When |
|---|---|
| Grey: stopped | traffic is paused |
| Green: all clear | every flow in the window classified BENIGN |
| Amber: suspicious | any SUSPICIOUS flow, or DDoS flows below the red level |
| Red: DDoS attack detected | **≥ 3 flows** classified DDoS **and** they are **≥ 5 %** of the window |

A flow is **DDoS** when the model's attack probability is ≥ 0.80 and
**SUSPICIOUS** at 0.50–0.80 (`config.yaml → risk`). The two-part red rule
stops a single stray false positive from turning the banner red.

Good follow-ups for an evaluator:
- Switch to **Isolation Forest** and launch a SYN flood. It marks most flows
  *suspicious* (amber) but rarely *DDoS*, because it only knows what normal
  looks like.
- Launch the **ICMP** or **HTTP flood**. Neither exists in the training data,
  and the models disagree (see [Attack scenarios](#attack-scenarios)).
- Open **Model Comparison** for the ROC and precision-recall curves of every model.

## Dashboard pages

| Page | What it does |
|---|---|
| **Live Detection** | The six-step demo above, on synthetic, live (TShark) or PCAP-replay traffic |
| **PCAP Analysis** | Upload a `.pcap` / `.pcapng` (≤ 200 MB). It is split into 5 s windows, scored and summarised (protocols, services, top talkers, flagged sources), and can be replayed in Live Detection at 1×, 5× or max speed. These are predictions only: a PCAP has no ground truth |
| **Dataset Manager** | List, upload (≤ 500 MB) and profile CSV datasets: rows, labels, duplicates, missing and infinite values, the protocol values found, the feature-availability grid and the label mapping. Check whether datasets can be combined, and export the processed CSV |
| **Model Training** | Choose datasets, target, combine strategy and, per model, hold-out ratio (80:20 / 75:25 / 70:30) or 5-fold CV, and the split type. Runs in the background with progress. Every run becomes a new registry version, which can be activated |
| **Model Comparison** | Final-test table with CV mean ± std, quality / error / speed charts, ROC and PR curves (log or linear scale), confusion matrices |
| **Reports** | Download the benchmark (CSV / JSON), the session report, the mitigation audit log and each training run, or open a printable HTML summary |

## Traffic sources

| Source | What feeds the models | Notes |
|---|---|---|
| **Synthetic** | Real benign hold-out flows plus injected attack flows | The default. Works everywhere, including Codespaces |
| **Live (TShark)** | Packets captured on an interface (e.g. `en0`, `eth0`), turned into flows every window | Needs TShark and capture permission. Injected attack flows can be added on top and are always labelled *simulated* |
| **PCAP replay** | Windows from a file analysed on the PCAP Analysis page | The attack button is disabled: recorded traffic is not altered |

Every flow carries its origin (`synthetic-normal`, `injected-attack`, `captured`
or `pcap`). The origin is shown in the flows table and is **never** a model input.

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
| TCP SYN flood | TCP | Replays real CIC-DDoS2019 `Syn` flows from the hold-out set | Yes |
| UDP flood | UDP | Replays real `UDP`, `DrDoS_UDP` and `UDP-lag` flows | Yes |
| ICMP flood | ICMP | Generated packet by packet, then turned into flows by the same extractor | **No: unseen attack** |
| HTTP request flood | TCP | Generated packet by packet (only 8 WebDDoS rows exist in CIC-DDoS2019) | **No: unseen** until CICIDS2017 is added |

What the models actually do with the unseen attacks: the share of injected
flows classified **DDoS** at full attack level, from one measured run.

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
it. The table for every model is in [docs/results.md](docs/results.md).

## Models

| Model | Type | Notes |
|---|---|---|
| XGBoost, LightGBM, CatBoost | Gradient-boosted trees | |
| Random Forest, Decision Tree | Trees | |
| SVM (RBF) | Kernel | Trained on a stratified 20,000-row subsample (RBF SVM training time grows quadratically), probabilities calibrated with a sigmoid |
| KNN, Logistic Regression, Gaussian Naive Bayes | Classic | |
| Isolation Forest | Unsupervised anomaly detector | Fit on **benign training flows only**. The alert threshold is the 95th percentile of benign *validation* scores, never chosen on the test set |
| Ensemble | Soft vote of XGBoost + Random Forest + LightGBM | |
| Attack-type model | Random Forest, multi-class | Names the family (SYN flood, UDP flood, Reflection: NTP, …) of flows already flagged |
| Threshold rules | Fixed limits on packet rate, byte rate and SYN/ACK ratio | The reference the ML models are measured against |

Each model is saved as one scikit-learn `Pipeline`: a median imputer, then
(for SVM, KNN, LR, NB and Isolation Forest only) `log1p` and a standard scaler,
then the model. The preprocessing is fit on training rows only and travels with
the model, so inference applies exactly the same steps.

## Training methodology

```
datasets ─▶ map each one to the 28-feature schema ─▶ combine ─▶ drop duplicates
        ─▶ split off the FINAL TEST SET (hold-out) ─────────────────────────────┐
        ─▶ training part: [optional 5-fold CV → choose hyper-parameters]        │
        ─▶ refit on the whole training part ─▶ evaluate ONCE on the test set ◀──┘
        ─▶ model registry (new version, optionally activated)
```

- **The independent test set always comes first.** It is a stratified 20 %,
  25 % or 30 % hold-out or, when the data allows, grouped by IP, split by time,
  or another dataset (*cross-dataset*). Nothing touches it until the final
  evaluation.
- **5-fold CV is for model selection only.** It is reported as *Validation
  (5-fold CV) mean ± std*. The *Final test* numbers always come from the hold-out.
  The two are kept apart in the UI, the reports and `metrics.json`.
- Duplicates are dropped **before** splitting, and a test checks that no row is
  in both train and test. The seed is fixed (`random_state: 42`). With *enforce
  identical settings* on, every model gets the same hold-out rows and the same folds.
- Settings live in `config/training.yaml` and can be edited on the Model
  Training page.

```bash
make train-all     # hold-out 80:20, all models, activates the new versions
make train-cv      # 5-fold CV for selection + final test (keeps the active versions)
make benchmark     # print the active models' final-test table
```

**Model registry**: `artifacts/models/<model>/<version>/` holds
`pipeline.joblib`, `schema.json`, `config.json` and `metrics.json`, with one
active version per model in `registry.json`. The original models from the
presentation deck are kept as `v1-legacy`.

## Datasets

| Dataset | Status | Where |
|---|---|---|
| CIC-DDoS2019 (70k-row sample) | Included, the default | `data/raw/cicddos2019_sample.csv` |
| CICIDS2017 | Download the *TrafficLabelling* (GeneratedLabelledFlows) CSVs | `data/raw/cicids2017/` |
| CSE-CIC-IDS2018 | Optional | `data/raw/<any folder>/` |
| UNSW-NB15 | Optional (training/testing-set CSVs or the raw 4-file set) | `data/raw/<any folder>/` |

- Every dataset is mapped into the canonical 28-feature schema **before** it is
  combined. The adapters, availability levels and protocol checks are described
  in [docs/features.md](docs/features.md).
- Labels are normalised to BENIGN / DDoS / DoS / Other Attack / Unknown
  ([docs/labels.md](docs/labels.md)). Unknown labels are reported, never merged
  silently.
- The CIC-DDoS2019 sample has **no IP, port or timestamp columns**, so grouped
  and time-based splits are disabled for it. The CICIDS2017 *TrafficLabelling*
  files have them.
- Downloaded datasets are gitignored. Files over 500 MB are copied into
  `data/raw/` by hand instead of uploaded.

```bash
make datasets      # profile everything in data/raw/
```

## Architecture

```
TRAINING   CSV datasets ─▶ dataset_loader ─▶ dataset_preprocessor (adapter per family → 28 features,
           availability, labels) ─▶ model_trainer (hold-out → CV → refit → final test)
           ─▶ model_evaluator ─▶ model_registry

INFERENCE  TShark live │ PCAP file │ synthetic profile ─▶ feature_extractor (packets → bidirectional flows
           → 28 features) ─▶ predictor (active registry version) ─▶ risk.assess ─▶ dashboard + dry-run mitigation
```

```
            ┌──────────────────────── AWS (dedicated VPC) ─────────────────────────┐
 test       │   ┌────────────┐   capture    ┌──────────────┐  score  ┌───────────┐ │
 traffic ──────▶│  EC2 host  │───(tshark)──▶│  28-feature  │────────▶│ ML models │ │
 (your own  │   │  web app   │              │  extraction  │         │ (registry)│ │
  machine)  │   │  :8000     │              └──────────────┘         └─────┬─────┘ │
            │   └────────────┘                                            │       │
            │   ┌────────────┐     alerts · dry-run mitigation log  ┌──────▼─────┐ │
            │   │ CloudWatch │◀─────────────────────────────────────│ Dashboard  │ │
            │   │ S3 · IAM   │                                      │ Flask :8501│ │
            │   └────────────┘                                      └────────────┘ │
            └──────────────────────────────────────────────────────────────────────┘
```

More detail: [docs/architecture.md](docs/architecture.md).

## Repository layout

```
ml-ddos-detection/
├── src/ddos/                     core package
│   ├── features.py                 28-feature schema v2 (+ legacy 14-feature schema)
│   ├── feature_extractor.py        CICFlowMeter mapping; packets → bidirectional flows
│   ├── capture.py                  live TShark capture
│   ├── pcap_processor.py           PCAP/PCAPNG validation, windowing, summary (background jobs)
│   ├── dataset_loader.py           find, profile and load CSV datasets
│   ├── dataset_preprocessor.py     per-family adapters, label normalisation, combine, export
│   ├── model_trainer.py            10 models + ensemble + attack-type model, hold-out / CV
│   ├── model_evaluator.py          11 metrics, ROC/PR curves, latency, throughput
│   ├── estimators.py               Isolation Forest wrapper, soft-vote ensemble, threshold rules
│   ├── model_registry.py           versioned models (v1-legacy, v2, …) + active version
│   ├── predictor.py                inference: schema check → pipeline → risk → attack type
│   ├── traffic_profiles.py         Banking / Healthcare / Military streams and attack scenarios
│   ├── risk.py · mitigation.py     probability → class + action; dry-run, logged mitigation
│   ├── detector.py · live.py       scoring wrapper and the on-EC2 capture loop
│   └── train.py · evaluate.py      legacy v1 training (kept for the deck's numbers)
├── webdash/                      the dashboard (Flask + HTML/CSS/JS + Chart.js)
│   ├── app.py                      Live Detection API
│   ├── pages_api.py                PCAP, datasets, training, registry, reports API
│   └── static/                     index.html, style.css, js/ (one module per page)
├── config/                       profiles.yaml (industries, attacks) · training.yaml
├── config.yaml                   paths, risk thresholds, legacy settings
├── dashboard/app.py              legacy Streamlit dashboard
├── webapp/app.py                 the monitored demo web service
├── tools/traffic_gen.py          controlled test-traffic generator (own server only)
├── infra/                        Terraform: VPC, SG, EC2, IAM, S3, CloudWatch
├── scripts/                      create_key.sh · deploy_app.sh · local_demo.sh
├── tests/                        pytest suite
└── docs/                         features · labels · architecture · results · runbook · DEPLOY
```

## Quickstart: run it locally (no AWS)

```bash
cd ml-ddos-detection
make install          # creates .venv and installs requirements
make train-all        # trains the 10 models + ensemble (a few minutes)
make dashboard        # http://localhost:8501
```

`make train` and `make evaluate` still build the legacy v1 models from the deck.

**Live capture on macOS** needs permission to read network interfaces. Install
Wireshark and run the *Install ChmodBPF* package from its disk image, then
restart the dashboard. Without it, the Live source shows TShark's "permission
denied" message and the other sources keep working.

## Run on GitHub Codespaces (free)

1. Push the project to a GitHub repository.
2. **Code ▸ Codespaces ▸ Create codespace on main**.
3. Setup runs automatically. It installs the requirements and TShark, then
   trains the legacy and the v2 models. This takes several minutes.
4. In the terminal: `make dashboard`, then **Open in Browser** on port 8501.

Synthetic traffic and PCAP analysis work fully. Live (TShark) capture inside a
Codespace only sees the container's own traffic (interface `eth0`). If it
reports "permission denied", run `newgrp wireshark` in the terminal before
`make dashboard`.

## Deploy to AWS

Follow **[docs/DEPLOY.md](docs/DEPLOY.md)** (tools, keys, apply, demo, teardown).
In short:

```bash
scripts/create_key.sh ml-ddos-key ap-south-1
cd infra && cp terraform.tfvars.example terraform.tfvars   # set key_name and admin_cidr (your IP/32)
terraform init && terraform apply
cd .. && scripts/deploy_app.sh "$(cd infra && terraform output -raw public_ip)" ml-ddos-key.pem
```

The dashboard is then at `http://<public_ip>:8501`, reachable only from your IP.
The defaults are Free Tier eligible (`t2.micro`). **Run `terraform destroy`
when you are done.**

## Limitations

- **Lab data, lab attacks.** CIC-DDoS2019 floods are very regular, so near-perfect
  test scores say more about the dataset than about real-world performance.
  Models trained on it may flag unusual but harmless traffic on a home or
  office network.
- **Unseen attacks.** There are no ICMP flows in the training data, and only 8
  HTTP-flood rows. Both scenarios are generated and labelled *unseen*, and the
  results above show how unreliable supervised models are on them.
- **Window-cut flows.** Live and PCAP flows are cut at the 5 s window edge.
  CICFlowMeter uses a 120 s timeout, so long benign connections look shorter
  and faster live than in training.
- **TCP flags as presence.** The CIC exports store flags as 0/1, so live flag
  counts are reduced to 0/1 before scoring (see [docs/features.md](docs/features.md)).
- **HTTPS by port only.** Encrypted payloads are never inspected. Port 443 is
  labelled HTTPS, nothing more.
- **Simulation, not protection.** The industry profiles are labels on
  simulated traffic. This project does not protect any real banking,
  healthcare or defence system, and the mitigation step only logs what it
  would do (dry-run).
- **No grouped or time splits on the default data.** The CIC-DDoS2019 sample has
  no IP or timestamp columns, so cross-dataset and time-based results need
  CICIDS2017.

## Scope and safety

- This is a **detection** project. `tools/traffic_gen.py` is a bounded load tool
  (rate- and duration-capped, no spoofing or amplification). It must only target
  **your own** server, with authorisation.
- Attack traffic in the dashboard is **simulated**: replayed dataset flows or
  generated packets, injected into the stream and never sent on a network.
- Mitigation is **controlled and logged**: it records the action it would take
  (dry-run by default) in `artifacts/mitigation_log.jsonl`.
- Out of scope: commercial WAFs, CDNs, multi-region defence.

## Tests

```bash
make test
```

129 tests cover the feature schema and protocol encoding, packet → flow
extraction, PCAP/PCAPNG and corrupt or empty files, dataset profiling and
adapters (CICFlowMeter, UNSW-NB15), label mapping, every model and split
option, 5-fold CV isolation from the test set, leakage checks, the registry,
the predictor, the industry profiles, every API endpoint and the dashboard's
scripts. Tests that need TShark or trained models skip when those are missing.
