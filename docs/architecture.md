# Architecture

## 1. Design goal

Capture traffic from a cloud-hosted service, turn it into flow-level features,
and classify each flow with machine learning instead of a single threshold.
The **same feature pipeline** is used offline (training on datasets) and online
(live capture, PCAP files, simulated traffic), so a model sees the same kind of
input in both.

Training and inference are separate pipelines that meet in the **model registry**:

```
TRAINING   CSV datasets ─▶ dataset_loader ─▶ dataset_preprocessor ─▶ model_trainer ─▶ model_evaluator
                                                                                          │
                                                                                          ▼
                                                                                   model_registry
                                                                                          │
INFERENCE  TShark │ PCAP │ synthetic ─▶ feature_extractor ─▶ predictor (active version) ◀─┘
                                                              │
                                                              ▼
                                                 risk.assess ─▶ dashboard · mitigation (dry-run) · CloudWatch
```

## 2. Components

| Layer | Component | Module |
|---|---|---|
| Hosting | EC2 web service in a dedicated VPC | `webapp/app.py`, `infra/` |
| Capture | TShark → per-packet fields (IPv4 and IPv6) | `ddos/capture.py` |
| PCAP files | Validation, 5 s windows, summary, background jobs | `ddos/pcap_processor.py` |
| Features | 28-feature canonical schema; packets → bidirectional flows; CICFlowMeter mapping | `ddos/features.py`, `ddos/feature_extractor.py` |
| Datasets | Discovery, profiling, per-family adapters, label normalisation, combining | `ddos/dataset_loader.py`, `ddos/dataset_preprocessor.py` |
| Training | 10 models + ensemble + attack-type model; hold-out first, optional 5-fold CV | `ddos/model_trainer.py`, `ddos/estimators.py` |
| Evaluation | 11 metrics, ROC/PR curves, latency, throughput, recall by family | `ddos/model_evaluator.py` |
| Registry | Versioned pipelines + schema + config + metrics; one active version per model | `ddos/model_registry.py` |
| Inference | Schema check → pipeline → probability → class, risk, action, attack type | `ddos/predictor.py`, `ddos/risk.py` |
| Simulation | Banking / Healthcare / Military streams; SYN, UDP, ICMP, HTTP floods | `ddos/traffic_profiles.py`, `config/profiles.yaml` |
| Live loop (EC2) | capture → score → mitigate → CloudWatch, every 5 s | `ddos/live.py`, `ddos/detector.py` |
| Mitigation | Controlled, logged, dry-run by default | `ddos/mitigation.py` |
| Cloud | S3 artifacts + CloudWatch metrics/logs | `ddos/cloud_sync.py` |
| UI | Six-page dashboard: Flask JSON API + HTML/CSS/JS + Chart.js | `webdash/` |
| Legacy | v1 training (14 features), kept for the deck's numbers | `ddos/train.py`, `ddos/evaluate.py` |

## 3. The flow-feature schema (the contract)

28 features in a fixed order (`ddos.features.FEATURE_COLUMNS_V2`):

- Flow (7): duration, packets/s, bytes/s, forward and backward packets and bytes
- Packet (5): payload length mean, std, max, min; average packet size
- TCP flags (5): SYN, ACK, FIN, RST, PSH counts
- UDP (2): UDP packet count, UDP byte rate
- Timing (4): inter-arrival time mean, std, max, min
- Rates (2): forward and backward packets/s
- Protocol (3): `is_tcp`, `is_udp`, `is_icmp` (from IANA numbers 6, 17, 1)

Definitions, units, the protocol encoding and per-dataset availability are in
[features.md](features.md). IP addresses, ports, the industry profile and the
flow's origin travel with each flow as metadata and are **never** model inputs.

Reading the features **together** is what lets a model tell a legitimate spike
(high rate, normal sizes, both directions active) from a flood (high rate, tiny
or uniform payloads, one direction, regular timing), and catch floods that
never cross a fixed per-flow rate.

## 4. No data leakage

`model_trainer` enforces this order:

```
combine datasets ─▶ drop flows with < 2 packets ─▶ drop duplicate rows
  ─▶ split off the FINAL TEST SET (stratified / grouped / time / cross-dataset)
  ─▶ [optional 5-fold CV on the training part only → choose hyper-parameters]
  ─▶ fit the pipeline on the whole training part ─▶ evaluate once on the test set
```

- Each model is one scikit-learn `Pipeline`: median imputer → (`log1p` +
  `StandardScaler` for SVM, KNN, LR, NB and Isolation Forest) → model. Every
  step is fit on training rows only, inside each CV fold as well.
- Isolation Forest is fit on **benign** training rows only. Its alert threshold
  is the 95th percentile of benign *validation* scores.
- Tests check that no row appears in both train and test, and that CV folds
  never contain test rows.
- CV results are reported as *Validation (5-fold CV)*. Only the hold-out
  produces *Final test* numbers.

## 5. Offline vs online

- **Offline (laptop, Codespace or EC2):** `python -m ddos.model_trainer`
  (`make train-all`) reads `config/training.yaml`, trains every model and
  writes a new registry version: `artifacts/models/<model>/<version>/` with
  `pipeline.joblib`, `schema.json`, `config.json` and `metrics.json`. It also
  writes `artifacts/benchmark.json`, a record of the run in `artifacts/runs/`,
  and the hold-out flows the simulator replays (`artifacts/holdout_flows.joblib`).
  The Model Training page runs the same code in a background job.
- **Online:** the dashboard and the EC2 live loop call `Predictor`, which
  loads the **active** version of the chosen model and checks that the incoming
  columns match the saved schema. It converts features to the definitions the
  model was trained on (e.g. TCP flags as 0/1 presence for CIC-trained models),
  then scores. Flagged flows also get an attack family from the attack-type model.

## 6. AWS mapping

| Synopsis requirement | AWS resource | Terraform file |
|---|---|---|
| Host the service | EC2 + Elastic IP | `compute.tf` |
| Dedicated network | VPC, subnet, IGW, route table | `network.tf` |
| Access control | Security group (restricted CIDR) | `security.tf` |
| Least-privilege identity | IAM role + instance profile | `iam.tf` |
| Storage | S3 (private, versioned, encrypted) | `storage.tf` |
| Monitoring | CloudWatch logs, alarm, dashboard | `monitoring.tf` |

On the host, three systemd services run: `ddos-webapp` (:8000),
`ddos-dashboard` (the Flask dashboard on :8501) and `ddos-detector` (the live
loop). `scripts/deploy_app.sh` ships the code, trains the models and starts them.

## 7. Data flow (one window, live)

```
packets ──tshark──▶ parsed fields ──flows_from_packets──▶ 28-feature flow rows
   ──predictor (active pipeline)──▶ probabilities ──risk.assess──▶ class + risk + action
        │                                     │
        ├── dashboard: banner, charts, flows   └── mitigation_log.jsonl (dry-run audit) ──▶ CloudWatch
        └── CloudWatch custom metrics (live loop)
```

The banner on the Live Detection page turns red only when **≥ 3 flows and
≥ 5 %** of the window are classified DDoS by the model. Injected (simulated)
attack flows are labelled as such and never change the classification logic.

## 8. Repository layout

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
│   ├── cloud_sync.py · config.py   S3 / CloudWatch (no-op off-cloud); configuration loader
│   └── train.py · evaluate.py …    legacy v1 pipeline (dataset, preprocess, models, synthetic)
├── webdash/                      the dashboard (Flask + HTML/CSS/JS + Chart.js)
│   ├── app.py                      Live Detection API
│   ├── pages_api.py · resources.py PCAP, datasets, training, registry, reports API; shared state
│   └── static/                     index.html, style.css, js/ (one module per page), fonts
├── config/                       config.yaml (paths, risk thresholds) · profiles.yaml · training.yaml
├── data/raw/                     the CIC-DDoS2019 sample; other datasets go here (gitignored)
├── webapp/app.py                 the monitored demo web service (:8000)
├── tools/traffic_gen.py          controlled test-traffic generator (own server only)
├── infra/                        Terraform: VPC, SG, EC2, IAM, S3, CloudWatch
├── scripts/                      create_key.sh · deploy_app.sh · local_demo.sh
├── tests/                        pytest suite
└── docs/                         this documentation
```

Generated at run time and gitignored: `artifacts/` (models, registry,
benchmark, mitigation log), `data/processed/` (profiles, exports) and
`data/uploads/` (PCAP jobs).
