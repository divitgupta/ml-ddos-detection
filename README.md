# ML-Based DDoS Detection in Cloud Networks

> Cloud Computing — Elective Project Based Learning · RV College of Engineering, CSE
> Divit Gupta (1RV24CS080) · Garvit Goyal (1RV24CS089) · Dhanush SC (1RV24CS074)
> Staff in charge: Dr Nagaraja G.S

A working, defensive-security DDoS **detection** system for a cloud-hosted
service. A small web app runs on AWS EC2; its network traffic is turned into
flow-level features; machine-learning models score every flow as benign or
DDoS-related; and a dashboard shows traffic, raises alerts, and triggers a
**controlled, logged** mitigation step. Three models are compared against a
fixed-threshold baseline on metrics we actually measure.

---

## Why this is more than a classifier

A fixed threshold ("alert if packets/sec > X") fails two ways, and this project
reproduces and measures both on the real CIC-DDoS2019 dataset:

1. **False alarms.** The threshold baseline flags **22.9% of benign traffic** as
   an attack; the ML models keep that at **0.1%**.
2. **Misses most attacks.** Many real attack flows don't trip a per-flow
   threshold. The baseline's overall recall is just **0.43** — it catches only
   **0.6% of TFTP**, **7% of UDP**, and **15% of SYN** flood flows. The ML models
   catch **~100%** by reading several flow features together.

That contrast — not raw accuracy — is the point of the project.

## Measured results — real CIC-DDoS2019 (held-out test set, 30,000 flows)

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Latency (ms/flow) |
|---|---|---|---|---|---|---|
| Random Forest | 0.998 | 1.000 | 0.998 | 0.999 | 0.001 | 0.0012 |
| XGBoost | 0.998 | 1.000 | 0.997 | 0.999 | 0.001 | 0.0003 |
| Isolation Forest | 0.844 | 0.966 | 0.828 | 0.892 | 0.101 | 0.0033 |
| **Threshold baseline** | 0.505 | 0.864 | 0.428 | 0.572 | **0.229** | 0.0000 |

Recall by attack type — where the baseline's blind spot shows (XGBoost vs baseline):

| Attack type | XGBoost | Threshold baseline |
|---|---|---|
| SYN flood | 0.996 | **0.155** |
| UDP flood | 1.000 | **0.070** |
| TFTP | 0.999 | **0.006** |
| DrDoS_UDP | 1.000 | **0.079** |
| UDP-Lag | 0.983 | **0.119** |
| DrDoS_LDAP / SNMP / NetBIOS | 1.000 | 1.000 |

**Feature selection (efficiency):** training keeps **9 of 14 features** (drops the
zero-variance `conn_frequency`, `unique_dst_ports`, `is_icmp` and the low-value
`syn_count`, `syn_ack_ratio`), so the ML models run on a smaller, faster input.

> Numbers come from `python -m ddos.evaluate` on a 150k-row stratified sample of
> CIC-DDoS2019 (22.7% benign). Re-run to regenerate `artifacts/metrics.json`;
> they shift slightly with the seed and are **not** assumed in advance. The
> project also ships a synthetic generator used automatically when the dataset
> isn't present (e.g. a fresh Codespace).

## Architecture

```
            ┌──────────────────────── AWS (dedicated VPC) ────────────────────────┐
            │                                                                      │
 test       │   ┌────────────┐   capture    ┌──────────────┐   score   ┌────────┐ │
 traffic ──────▶│  EC2 host  │────(tshark)──▶│  feature     │──────────▶│  ML    │ │
 (your 2nd  │   │  web app   │               │  extraction  │           │ models │ │
  machine)  │   │  :8000     │               └──────────────┘           └───┬────┘ │
            │   └────────────┘                                              │      │
            │         │  flows + metrics                      risk + class  │      │
            │         ▼                                                     ▼      │
            │   ┌────────────┐      alerts / mitigation log     ┌──────────────┐  │
            │   │ CloudWatch │◀─────────────────────────────────│  Streamlit   │  │
            │   │ S3 · IAM   │                                   │  dashboard   │  │
            │   └────────────┘                                   │  :8501       │  │
            │                                                    └──────────────┘  │
            └──────────────────────────────────────────────────────────────────────┘
```

Offline, the same feature pipeline trains the models; online, the EC2 host runs
the identical pipeline on captured traffic, so a flow is treated the same way in
both paths. See [docs/architecture.md](docs/architecture.md).

## Repository layout

```
ml-ddos-detection/
├── src/ddos/            core package
│   ├── features.py        shared flow-feature schema (train == live)
│   ├── synthetic.py       labelled flow generator (stand-in for CIC-DDoS2019)
│   ├── dataset.py         loader: synthetic OR CIC-DDoS2019 CSVs
│   ├── preprocess.py      clean, imbalance report, split-before-scale (no leakage)
│   ├── models.py          Random Forest, XGBoost, Isolation Forest, threshold baseline
│   ├── risk.py            probability → class + risk score + action
│   ├── train.py / evaluate.py   train + measure metrics
│   ├── detector.py        unified scoring engine used by the dashboard + live loop
│   ├── capture.py         tshark → flow features (or simulated window)
│   ├── live.py            on-EC2 capture→score→mitigate→CloudWatch loop
│   ├── mitigation.py      controlled, logged mitigation (dry-run by default)
│   └── cloud_sync.py      S3 + CloudWatch (no-op off-cloud)
├── webdash/             web dashboard — Flask JSON API + HTML/CSS/JS + Chart.js
│   ├── app.py             Flask server (serves the page + /api/* endpoints)
│   └── static/            index.html, style.css, app.js
├── dashboard/app.py     legacy Streamlit dashboard (optional)
├── webapp/app.py        the monitored demo web service
├── tools/traffic_gen.py controlled, authorised test-traffic generator
├── infra/               Terraform: VPC, SG, EC2, IAM, S3, CloudWatch
├── scripts/             create_key.sh · deploy_app.sh · local_demo.sh
├── tests/               pytest suite
└── docs/                architecture · runbook · results
```

## Quickstart — run it locally (no AWS)

```bash
cd ml-ddos-detection
make install          # creates .venv and installs requirements
make train            # trains the 3 models + baseline into artifacts/
make evaluate         # writes artifacts/metrics.json and prints the table
make dashboard        # web dashboard (Flask + Chart.js) on http://localhost:8501
```

In the dashboard: pick a model, switch **Traffic phase** to **surge**, press
**Step** (or toggle **Auto**) and watch detection, alerts and mitigation.

Run the demo web service and send it controlled traffic:

```bash
make webapp                                   # http://localhost:8000
make traffic                                  # normal load
.venv/bin/python tools/traffic_gen.py --mode surge --duration 20   # surge
```

## Run on GitHub Codespaces (free, no card)

A one-click cloud environment — the dashboard runs in the cloud with a public URL.

1. Push this project to a GitHub repo (see below).
2. On the repo page: **Code ▸ Codespaces ▸ Create codespace on main**.
3. Wait for setup to finish (it installs dependencies and trains the models
   automatically), then in the terminal run:
   ```bash
   make dashboard
   ```
4. Click **Open in Browser** on the forwarded **port 8501**.

Capture runs in **simulation mode** in a Codespace (containers can't sniff a real
NIC), so use the dashboard's **surge** phase to drive detection — everything else
(models, alerts, mitigation log, model comparison) is fully real.

## Quickstart — deploy to AWS

New to AWS? Follow the complete walkthrough in **[docs/DEPLOY.md](docs/DEPLOY.md)**
(installs tools, keys, apply, teardown). Reference details are in
[infra/README.md](infra/README.md) and the demo order in
[docs/runbook.md](docs/runbook.md). In short:

```bash
scripts/create_key.sh ml-ddos-key ap-south-1     # make an SSH key pair
cd infra && cp terraform.tfvars.example terraform.tfvars
#  set key_name and admin_cidr (your IP /32), then:
terraform init && terraform apply
cd .. && scripts/deploy_app.sh "$(cd infra && terraform output -raw public_ip)" ml-ddos-key.pem
```

Open `http://<public_ip>:8501` for the dashboard. **`terraform destroy` when
done** so the instance stops costing money.

The defaults are **Free Tier eligible** (`t2.micro`, 20 GB `gp2`, one public IPv4)
and run at ~$0 for an eligible account — see [infra/README.md](infra/README.md#free-tier)
for the exact allowances and the one caveat (don't switch to `t3.micro` in a Region
that offers `t2.micro`, or it gets billed).

## Using the real CIC-DDoS2019 dataset

`config.yaml` is set to `dataset_source: cicddos2019`. Put the CIC-DDoS2019
CSV(s) (CICFlowMeter export, with `Class`/`Label` columns) in `data/raw/` and
`make train` uses them — `dataset.py` maps the columns onto the feature schema
and `cic_max_rows` caps the stratified sample for speed. If no CSV is present
(e.g. a fresh Codespace), training **falls back to the synthetic generator
automatically**, so the project always runs. The dataset file itself is
gitignored (too large to commit).

## Scope & safety

- This is a **detection** project. The traffic generator is a bounded load tool
  (rate- and duration-capped, no spoofing/amplification) and must only target
  **your own** server, with authorisation.
- Mitigation is **controlled and logged**: it records the action it would take
  and runs in dry-run by default. It never firewalls a host on its own.
- Out of scope (per the synopsis): commercial WAFs, CDNs, multi-region defence.

## Tests

```bash
make test        # 10 tests: schema, no-leakage split, model learning, risk, mitigation, capture
```
