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
reproduces and measures both:

1. **False alarms on genuine spikes.** A legitimate flash crowd looks "loud" on a
   single number. On our test set the threshold baseline flags **24.9% of benign
   traffic** as an attack; the ML models keep that under **0.1%**.
2. **Blind to low-and-slow attacks.** Application-layer floods kept under the
   threshold slip through. The baseline catches only **4% of HTTP floods**; the
   ML models catch **~100%** by reading several flow features together.

That contrast — not raw accuracy — is the point of the project.

## Measured results (held-out test set, 3,600 flows)

| Model | Accuracy | Precision | Recall | F1 | False-positive rate | Latency (ms/flow) |
|---|---|---|---|---|---|---|
| Random Forest | 1.000 | 1.000 | 1.000 | 1.000 | 0.000 | 0.0035 |
| XGBoost | 0.999 | 0.999 | 0.998 | 0.999 | 0.000 | 0.0003 |
| Isolation Forest | 0.925 | 0.830 | 0.974 | 0.896 | 0.100 | 0.0056 |
| **Threshold baseline** | 0.741 | 0.591 | 0.720 | 0.649 | **0.249** | 0.0001 |

Recall by attack type — where the baseline's blind spot shows:

| Attack type | XGBoost | Threshold baseline |
|---|---|---|
| SYN flood (volumetric) | 1.000 | 1.000 |
| UDP flood (volumetric) | 0.996 | 1.000 |
| ICMP flood (volumetric) | 1.000 | 1.000 |
| **HTTP flood (low-and-slow)** | 0.996 | **0.043** |
| **Slow-rate (low-and-slow)** | 1.000 | **0.654** |

> Numbers come from `python -m ddos.evaluate` on this machine; re-run it to
> regenerate `artifacts/metrics.json`. They will shift slightly with the random
> seed and are **not** assumed in advance.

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

The project runs out of the box on a synthetic flow generator so no multi-GB
download is needed. To use the real dataset instead: put its CSVs in `data/raw/`,
set `dataset_source: cicddos2019` in `config.yaml`, and re-run `make train`.
`dataset.py` maps the CICFlowMeter columns onto the same feature schema.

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
