# ML-Based DDoS Detection in Cloud Networks

> Cloud Computing — Elective Project Based Learning · RV College of Engineering, CSE
> Divit Gupta (1RV24CS080) · Garvit Goyal (1RV24CS089) · Dhanush SC (1RV24CS074)
> Staff in charge: Dr Nagaraja G.S

A defensive-security platform that **detects** DDoS traffic flow by flow.
Network traffic (a live capture, a recorded PCAP file or a simulated stream) is
turned into flows with **28 features**. One of **10 machine-learning models**
(or an ensemble) scores every flow. A six-page web dashboard shows the result,
raises alerts and records a **controlled, dry-run** mitigation action, with
every graph refreshing once a second. It runs in the cloud on **GitHub
Codespaces** (an Azure-hosted Linux container), or on a laptop.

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

## Run it in GitHub Codespaces

1. **Code ▸ Codespaces ▸ Create codespace on main.** (For the lowest latency from
   India: *⋯ ▸ New with options ▸ Region: Southeast Asia*.)
2. Wait for setup (about 10 minutes the first time). It installs the
   requirements and TShark, trains the models and starts the dashboard.
3. The dashboard opens in a new tab. If it doesn't: **Ports** tab ▸
   *DDoS dashboard (8501)* ▸ *Open in Browser*.

Reopening a stopped Codespace takes about a minute; the dashboard starts by
itself and the trained models are kept. Restart it with
`bash .devcontainer/start-dashboard.sh`.

Then, on **Live Detection**:

1. Choose a **target environment**: Banking, Healthcare or Military (simulated services only).
2. Choose an **ML model**.
3. **▶ Start traffic**: normal flows, banner green.
4. Choose an attack scenario and **⚡ Launch DDoS attack**: attack flows ramp up 15 → 40 → 70 → 100 per second.
5. **Observe**: the banner turns red only when the model classifies ≥ 3 flows and ≥ 5 % of the window as DDoS.
6. **■ Stop attack**: back to green.

Traffic sources: **Synthetic** (the default), **Live (TShark)** on the
Codespace's own `eth0`, or a **PCAP** replayed at 1× / 5× / max.

The repository includes **six flow datasets** (CIC-DDoS2019 and CIC-IDS2017 samples,
the cloud DDoS, flooding, SDN and lab datasets) and **23 PCAP captures** (DDoS floods,
reflection attacks, Dridex/Ursnif malware traffic, benign control), so
everything works in a Codespace without downloads. See [data/README.md](data/README.md).
On the PCAP Analysis page, pick a capture under *Or a capture included in the repository*
and click **Analyse bundled capture**. To add another dataset, drag the CSV onto
`data/raw/` in the Codespace's Explorer and click **↻ Refresh** on the Dataset Manager page.

**On a laptop:**

```bash
make install      # create .venv and install requirements
make train-all    # train the 10 models + ensemble (a few minutes)
make dashboard    # http://localhost:8501
```

The earlier AWS EC2 deployment (Terraform, CloudWatch) is kept on the
`backup/aws-ec2-version` branch.

## Documentation

| Document | What's in it |
|---|---|
| [docs/dashboard.md](docs/dashboard.md) | The six pages, banner rules, traffic sources, industry profiles, attack scenarios |
| [docs/training.md](docs/training.md) | The models, training methodology (hold-out first, CV for selection only), model registry, datasets |
| [docs/features.md](docs/features.md) | The 28 features, protocol encoding, per-dataset availability |
| [docs/results.md](docs/results.md) | Every metric, CV scores, per-family recall, unseen-attack results, the historical v1 numbers |
| [docs/architecture.md](docs/architecture.md) | Components, data flow, leakage rules, Codespaces hosting, repository layout |
| [docs/runbook.md](docs/runbook.md) | Setting up the Codespace, the demo script and viva talking points |
| [docs/labels.md](docs/labels.md) | How dataset labels map to BENIGN / DDoS / DoS / Other Attack |

## Repository layout

```
src/ddos/     detection package: features, capture, PCAP, datasets, training, registry, predictor
webdash/      the dashboard (Flask API + HTML/CSS/JS + Chart.js)
config/       config.yaml (paths, risk thresholds) · profiles.yaml · training.yaml
data/raw/     the six bundled flow datasets (full-size downloads placed here stay local)
data/pcaps/   bundled PCAP captures for the PCAP Analysis page
.devcontainer/  GitHub Codespaces: container, setup (TShark, training), dashboard start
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

More caveats: window-cut live flows and TCP-flag definitions in
[docs/features.md](docs/features.md), dataset caveats in [docs/results.md](docs/results.md).

## Tests

```bash
make test         # 138 tests
```
