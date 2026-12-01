# ML-Based DDoS Detection in Cloud Networks

> Cloud Computing — Elective Project Based Learning · RV College of Engineering, CSE
> Divit Gupta (1RV24CS080) · Garvit Goyal (1RV24CS089) · Dhanush SC (1RV24CS074)
> Staff in charge: Dr Nagaraja G.S

A defensive-security platform that **detects** DDoS traffic flow by flow.
Network traffic (a live capture, a recorded PCAP file or a simulated stream) is
turned into flows with **28 features**. One of **10 machine-learning models**
(or an ensemble) scores every flow. A six-page web dashboard shows the result,
raises alerts and records a **controlled, dry-run** mitigation action. It runs
on a laptop, in GitHub Codespaces or on AWS EC2.

**The attack alert comes only from the model's predictions.** The dashboard's
"Launch DDoS attack" button adds attack traffic to the stream. Whether it is
detected is up to the selected model.

## Results

Final test on 12,758 hold-out CIC-DDoS2019 flows that were never used for training:

| Model | Recall | False-positive rate | F1 |
|---|---|---|---|
| Ensemble (XGBoost + Random Forest + LightGBM) | 0.9989 | 0.07 % | **0.9993** |
| Random Forest | 0.9983 | **0.04 %** | 0.9991 |
| XGBoost | 0.9985 | 0.14 % | 0.9990 |
| Isolation Forest (no attack labels) | 0.9537 | 5.3 % | 0.9687 |
| *Fixed threshold rules* | **0.4092** | **14.6 %** | 0.5639 |

A fixed rule ("alert if packets/s > X") misses most floods: it catches 15 % of
SYN-flood flows, 5 % of UDP-flood flows and 0.3 % of TFTP-reflection flows. The
tree models catch over 99 % of each. All 11 models, the 5-fold CV scores and the
recall per attack family are in [docs/results.md](docs/results.md).

## Quickstart

```bash
make install      # create .venv and install requirements
make train-all    # train the 10 models + ensemble (a few minutes)
make dashboard    # http://localhost:8501
```

Then, on **Live Detection**:

1. Choose a **target environment**: Banking, Healthcare or Military (simulated services only).
2. Choose an **ML model**.
3. **▶ Start traffic**: normal flows, banner green.
4. Choose an attack scenario and **⚡ Launch DDoS attack**: attack flows ramp up 15 → 40 → 70 → 100 per window.
5. **Observe**: the banner turns red only when the model classifies ≥ 3 flows and ≥ 5 % of the window as DDoS.
6. **■ Stop attack**: back to green.

**GitHub Codespaces:** *Code ▸ Codespaces ▸ Create codespace*. Setup installs
everything and trains the models, then run `make dashboard` and open port 8501.

**AWS:** Terraform in `infra/` and `scripts/deploy_app.sh`. Follow
[docs/DEPLOY.md](docs/DEPLOY.md), and run `terraform destroy` when you are done.

## Documentation

| Document | What's in it |
|---|---|
| [docs/dashboard.md](docs/dashboard.md) | The six pages, banner rules, traffic sources, industry profiles, attack scenarios |
| [docs/training.md](docs/training.md) | The models, training methodology (hold-out first, CV for selection only), model registry, datasets |
| [docs/features.md](docs/features.md) | The 28 features, protocol encoding, per-dataset availability |
| [docs/results.md](docs/results.md) | Every metric, CV scores, per-family recall, unseen-attack results, the v1 deck numbers |
| [docs/architecture.md](docs/architecture.md) | Components, data flow, leakage rules, AWS mapping, repository layout |
| [docs/runbook.md](docs/runbook.md) | The demo script for the evaluation and viva talking points |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Step-by-step AWS Free Tier deployment and teardown |
| [docs/labels.md](docs/labels.md) | How dataset labels map to BENIGN / DDoS / DoS / Other Attack |

## Repository layout

```
src/ddos/     detection package: features, capture, PCAP, datasets, training, registry, predictor
webdash/      the dashboard (Flask API + HTML/CSS/JS + Chart.js)
config/       config.yaml (paths, risk thresholds) · profiles.yaml · training.yaml
data/raw/     the CIC-DDoS2019 sample (other datasets go here, gitignored)
webapp/       the monitored demo web service
tools/        controlled test-traffic generator (your own server only)
infra/        Terraform for AWS (VPC, EC2, IAM, S3, CloudWatch)
scripts/      key creation, deployment, local demo
tests/        pytest suite (make test)
docs/         documentation
```

## Limitations and safety

- **Lab data.** CIC-DDoS2019 floods are very regular, so near-perfect scores say
  more about the dataset than about real networks.
- **Unseen attacks.** The ICMP and HTTP floods are not in the training data, and
  supervised models mostly miss them; Isolation Forest flags them as suspicious.
- **Simulation, not protection.** The industry profiles are labels on simulated
  traffic, attack traffic is never sent on a network, and mitigation only logs
  what it would do (dry-run).
- `tools/traffic_gen.py` is rate- and duration-capped and must only target
  **your own** server, with authorisation.

More caveats: window-cut live flows and TCP-flag definitions in
[docs/features.md](docs/features.md), dataset caveats in [docs/results.md](docs/results.md).

## Tests

```bash
make test         # 129 tests
```
