# Architecture

## 1. Design goal

Capture traffic from a cloud-hosted service, turn it into flow-level features,
and classify each flow with machine learning instead of a single threshold. The
**same preprocessing pipeline** is used offline (training) and online (live
detection), so the model sees the same kind of input in both.

## 2. Components

| Layer | Component | Module |
|---|---|---|
| Hosting | EC2 web service in a dedicated VPC | `webapp/app.py`, `infra/` |
| Capture | TShark → per-packet fields → flows | `ddos/capture.py` |
| Features | 14 flow-level features, one schema | `ddos/features.py` |
| Data | synthetic generator or CIC-DDoS2019 | `ddos/synthetic.py`, `ddos/dataset.py` |
| Preprocess | clean → imbalance report → split → scale | `ddos/preprocess.py` |
| Models | RF, XGBoost, Isolation Forest, baseline | `ddos/models.py` |
| Scoring | probability → class, risk, action | `ddos/risk.py`, `ddos/detector.py` |
| Live loop | capture → score → mitigate → metrics | `ddos/live.py` |
| Mitigation | controlled, logged, dry-run default | `ddos/mitigation.py` |
| Cloud | S3 artifacts + CloudWatch metrics/logs | `ddos/cloud_sync.py` |
| UI | Streamlit dashboard | `dashboard/app.py` |

## 3. The flow-feature schema (the contract)

Fourteen features, computed identically offline and live
(`ddos/features.FEATURE_COLUMNS`):

- Volume: `flow_duration`, `packet_rate`, `byte_rate`, `mean_packet_size`,
  `packet_count`, `byte_count`
- Behaviour: `conn_frequency`, `syn_count`, `ack_count`, `syn_ack_ratio`,
  `unique_dst_ports`
- Protocol one-hot: `is_tcp`, `is_udp`, `is_icmp`

Reading these **together** is what lets the models separate a legitimate spike
(high rate, normal SYN/ACK, large packets) from a flood (high rate, skewed
SYN/ACK, tiny packets, port spray), and catch a low-and-slow attack (modest rate,
elevated connection frequency, short flows) that no single threshold trips.

## 4. No data leakage

`preprocess.split_and_scale()` enforces the ordering the synopsis calls for:

```
clean → imbalance report → train/val/test split → fit StandardScaler on TRAIN ONLY
→ transform val/test with that fitted scaler
```

The scaler is never fit on validation or test data. Tree models (RF, XGBoost)
train on the raw unscaled features (they are scale-invariant); the Isolation
Forest trains on the scaled features and on the **benign** rows only, learning a
"normal" profile and flagging deviations.

**Feature selection (efficiency).** After the split, training drops zero-variance
features and ranks the rest by Random Forest importance, keeping those that cover
99% of the importance mass (on CIC-DDoS2019: 9 of 14). The ML models train and
score on this reduced set; the threshold baseline still reads all features. The
selected list is stored in `metadata.json` and the detector uses it at inference,
so training and live scoring stay aligned.

## 5. Offline vs online

- **Offline (laptop / EC2):** `train.py` fits the models and saves
  `artifacts/*.joblib` + the fitted scaler + `metadata.json`. `evaluate.py`
  measures accuracy, precision, recall, F1, false-positive rate, per-attack
  recall and per-flow detection latency into `metrics.json`.
- **Online (EC2):** `live.py` captures a window with TShark, builds the same
  feature rows, loads the saved models + scaler via `detector.py`, scores every
  flow, logs a controlled mitigation action for high-risk source IPs, and
  publishes per-window counts + mean risk to CloudWatch.

## 6. AWS mapping

| Synopsis requirement | AWS resource | Terraform file |
|---|---|---|
| Host the service | EC2 + Elastic IP | `compute.tf` |
| Dedicated network | VPC, subnet, IGW, route table | `network.tf` |
| Access control | Security group (restricted CIDR) | `security.tf` |
| Least-privilege identity | IAM role + instance profile | `iam.tf` |
| Storage | S3 (private, versioned, encrypted) | `storage.tf` |
| Monitoring | CloudWatch logs, alarm, dashboard | `monitoring.tf` |

## 7. Data flow (one window, live)

```
packets ──tshark──▶ parsed fields ──aggregate──▶ flow rows ──scaler/detector──▶
  probabilities ──risk.assess──▶ class + risk + action
      │                                   │
      ├── CloudWatch custom metrics        └── mitigation.jsonl (audit log) ──▶ CloudWatch
      └── dashboard tables + charts
```
