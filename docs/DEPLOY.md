# Deploying to the cloud (AWS Free Tier) — step by step

This takes the project from nothing to a running dashboard on an AWS EC2 server,
staying inside the Free Tier (~$0 for an eligible account). Follow it top to
bottom. Commands run on your Mac unless it says "on the host".

Rough time: 45–60 min the first time, about half of it model training on the server. Teardown at the end is one command.

---

## 0. What you need first

- An **AWS account**. Sign up at https://aws.amazon.com (needs a card for
  verification; Free Tier usage is $0). If your college gives AWS Academy access,
  that works too.
- This project on your Mac (the `ml-ddos-detection/` folder).
- About 2 GB free disk for tools.

You'll install two command-line tools below: the **AWS CLI** and **Terraform**.

---

## 1. Install the AWS CLI and sign in

**Install:**
```bash
brew install awscli
```
(If `brew` isn't set up, download the installer from
https://aws.amazon.com/cli/ instead.)

**Get access keys** (so the CLI can act on your account):
1. AWS Console → search **IAM** → **Users** → **Create user**.
2. Name it e.g. `ddos-deploy`. On permissions, attach **AdministratorAccess**
   (simplest for a student project; you delete the user at the end).
3. Open the user → **Security credentials** → **Create access key** → choose
   **Command Line Interface (CLI)** → copy the **Access key** and **Secret**.

**Configure:**
```bash
aws configure
```
Paste the Access key, the Secret, set region to **ap-south-1** (Mumbai), and
output **json**. Verify:
```bash
aws sts get-caller-identity
```
You should see your account number.

---

## 2. Install Terraform

Terraform provisions the cloud resources. On macOS:
```bash
xcode-select --install          # if not already installed (one-time)
brew install hashicorp/tap/terraform
terraform version
```
If brew gives trouble, download the binary from
https://developer.hashicorp.com/terraform/install (unzip, move `terraform` to
`/usr/local/bin`).

---

## 3. Create an SSH key pair

This is how you log into the server. From the project folder:
```bash
cd "ml-ddos-detection"
scripts/create_key.sh ml-ddos-key ap-south-1
```
This saves `ml-ddos-key.pem` locally and prints your current public IP — **copy
that IP**, you need it next. (It also tells AWS about the key.)

If the script fails, create the key in the Console: EC2 → **Key Pairs** →
**Create key pair** → name `ml-ddos-key`, type RSA, `.pem` → download it, then
`chmod 600 ml-ddos-key.pem`.

---

## 4. Configure the deployment

```bash
cd infra
cp terraform.tfvars.example terraform.tfvars
```
Open `terraform.tfvars` in an editor and set two values:
```hcl
key_name   = "ml-ddos-key"        # the key pair name from step 3
admin_cidr = "YOUR.IP.HERE/32"    # the IP printed in step 3, with /32
```
`admin_cidr` locks SSH + the dashboard + the web app to **only your IP**. If your
IP changes later (e.g. different Wi-Fi), re-run and `terraform apply` again.

> Leave `instance_type` as the default `t2.micro` — that's the Free Tier one in
> this region. Don't change it to `t3.micro` here, or AWS will bill it.

---

## 5. Provision the infrastructure

```bash
terraform init          # downloads the AWS provider (first time only)
terraform apply         # review the plan, then type: yes
```
This creates the VPC, security group, IAM role, S3 bucket, CloudWatch, and the
EC2 server (~2–3 min). When it finishes it prints outputs including
`public_ip`, `web_app_url`, `dashboard_url`.

Grab the IP:
```bash
terraform output -raw public_ip
```

---

## 6. Ship the app and train the model on the server

From the project root (not `infra/`):
```bash
cd ..
scripts/deploy_app.sh "$(cd infra && terraform output -raw public_ip)" ml-ddos-key.pem
```
This waits for the server's first-boot setup, then:

1. copies the code, the dashboard and the CIC-DDoS2019 sample (about 6 MB compressed);
2. installs Python 3.11 and the requirements in `/opt/ddos/.venv`;
3. **trains the models on the server**: the legacy v1 models, then the 10 models
   plus the ensemble on the 28-feature schema;
4. starts three services: the web app (:8000), the dashboard (:8501, the Flask
   dashboard) and the live detector, which captures on the server's real
   network interface.

Expect **20–30 minutes** on `t2.micro`, mostly model training. The 2 GB swap
file keeps it from running out of memory, which also makes it slow. At the end
the script prints a line like:
```
CAPTURE INTERFACE: enX0   (type this into the dashboard's Live (TShark) interface box)
```
Note that name. Amazon Linux 2023 names the interface `enX0` or `ens5`, not
always `eth0`.

The script is safe to run again after a code change. It restarts the services
so they pick up the new code.

---

## 7. Open it

In your browser (works only from the IP you set in `admin_cidr`):

- **Dashboard:** `http://<public_ip>:8501`
- **Web service:** `http://<public_ip>:8000`

In the dashboard (**Live Detection** page), run the six-step demo:

1. **Target environment**: Banking, Healthcare or Military.
2. **ML model**: e.g. XGBoost or Ensemble.
3. **▶ Start traffic**: normal flows, banner green.
4. Choose an **attack scenario**, then **⚡ Launch DDoS attack**: simulated attack
   flows are added and ramp up over four windows.
5. **Observe**: the banner turns red only if the model classifies the flows as
   DDoS. Alerts and dry-run mitigation actions appear.
6. **■ Stop attack**: back to green.

The other five pages (PCAP Analysis, Dataset Manager, Model Training, Model
Comparison, Reports) work the same as on a laptop. Training a new version on
`t2.micro` is slow, so prefer to train on a laptop for experiments.

---

## 8. Run the live demo (optional, the "real" version)

**Live capture in the dashboard.** Traffic source → **Live (TShark)**, type the
capture interface printed in step 6 (e.g. `enX0`), then **▶ Start traffic**.
The flows are the server's own real traffic.

**Send controlled traffic** from your Mac (authorised: it's your own server):
```bash
# gentle, normal load
python tools/traffic_gen.py --url http://<public_ip>:8000/ --mode normal --duration 30 --yes
# a controlled HTTP surge
python tools/traffic_gen.py --url http://<public_ip>:8000/ --mode surge  --duration 30 --yes
```
The surge is an HTTP load, and HTTP floods are not in the CIC-DDoS2019
training data. Report what the model says: supervised models may flag little
of it, while Isolation Forest is more likely to mark it suspicious. To show
detection on top of real captured traffic, keep the Live source and press
**⚡ Launch DDoS attack**. The added flows are labelled *simulated*.

The **detector service** scores the server's traffic every 5 s in the
background, writes dry-run mitigation entries and publishes counts to
CloudWatch (Console → CloudWatch → Dashboards → `ml-ddos-detection-dashboard`).

Full demo script: [runbook.md](runbook.md).

---

## 9. TEAR DOWN when you're done  ⚠️ important

Free Tier hours are limited, so don't leave it running for weeks. Remove
**everything** with one command:
```bash
cd infra
terraform destroy          # type: yes
```
Then, to be thorough: delete the IAM user you made in step 1, and (optional)
delete the key pair in EC2 → Key Pairs.

---

## Staying free — the short version

| Thing | Free Tier default | Don't do |
|---|---|---|
| Instance | `t2.micro`, 750 hrs/mo for 12 mo | Switch to `t3.micro` in ap-south-1 (billed) |
| Disk | 20 GB `gp2` (free up to 30 GB) | Raise much above 30 GB |
| Public IP | 1 address, free 750 hrs/mo for 12 mo | Allocate extra Elastic IPs |
| S3 / CloudWatch | tiny usage, within always-free | — |

Set a **billing alarm** (Console → Billing → Budgets) for, say, $1, so you're
warned instantly if anything slips outside Free Tier. And remember step 9.

---

## If something goes wrong

- **`terraform apply` error about the key pair** → the `key_name` in
  `terraform.tfvars` must exactly match a key pair that exists in `ap-south-1`.
- **Can't open the dashboard** → your IP changed. Re-run `scripts/create_key.sh`
  (just for the IP), update `admin_cidr`, `terraform apply` again.
- **`deploy_app.sh` can't connect** → the server may still be booting; the script
  retries, but you can wait a minute and re-run it. It's safe to run twice.
- **Dashboard slow / crashes** → `t2.micro` is small; the 2 GB swap handles it but
  it's not fast. Fine for a demo; bump `instance_type` (will leave Free Tier) only
  if you need speed.
- **The model list says "No models — run make train-all"** → training did not
  finish (e.g. the SSH session dropped). Re-run `scripts/deploy_app.sh`; it is
  safe to run twice.
- **Live (TShark) says "permission denied" or "no such device"** → check the
  interface name with `ip route show default` on the host (the word after `dev`)
  and type that into the dashboard.
- **SSH in to look around:** `ssh -i ml-ddos-key.pem ec2-user@<public_ip>`, then
  `sudo systemctl status ddos-dashboard`,
  `sudo journalctl -u ddos-dashboard -n 50`,
  `tail -f /var/log/ddos-detector.log` (capture problems show up there as
  `[live] capture failed on …`) or
  `tail -f /opt/ddos/artifacts/mitigation_log.jsonl`.
- **Want the old Streamlit dashboard instead?** It is still in
  `dashboard/app.py`. `deploy_app.sh` replaces it with the Flask dashboard
  through `/etc/systemd/system/ddos-dashboard.service.d/override.conf`. Delete
  that file, then run `sudo systemctl daemon-reload && sudo systemctl restart ddos-dashboard`.
