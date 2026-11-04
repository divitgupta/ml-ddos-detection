# Infrastructure (Terraform)

Provisions the AWS environment from the synopsis: a monitored EC2 web service in
its own VPC, with security groups, IAM, S3 and CloudWatch.

## What gets created

| File | Resources |
|------|-----------|
| `network.tf` | VPC, public subnet, internet gateway, route table |
| `security.tf` | Security group (SSH 22, web app 8000, dashboard 8501) — locked to `admin_cidr` |
| `iam.tf` | EC2 role + instance profile: scoped S3, CloudWatch, SSM |
| `storage.tf` | Private, versioned, encrypted S3 bucket for artifacts/logs |
| `compute.tf` | EC2 instance (Amazon Linux 2023) + Elastic IP, bootstrapped by `user_data.sh.tftpl` |
| `monitoring.tf` | CloudWatch log group, custom-metric alarm, dashboard |

The EC2 user-data installs Python, TShark and the CloudWatch agent, and writes
three systemd units (`ddos-webapp`, `ddos-dashboard`, `ddos-detector`). The app
code and model training are shipped afterwards by `scripts/deploy_app.sh`.

## Prerequisites

- An AWS account and the AWS CLI configured (`aws configure`).
- Terraform >= 1.3.
- An EC2 key pair (create one with `scripts/create_key.sh <name> <region>`).

## Deploy

```bash
cd infra
cp terraform.tfvars.example terraform.tfvars
#  edit terraform.tfvars: set key_name and admin_cidr (your IP /32)

terraform init
terraform apply          # review the plan, then type yes

#  ship the app + train the models + start services:
cd ..
scripts/deploy_app.sh "$(cd infra && terraform output -raw public_ip)" <your-key>.pem
```

Then open:

- Web service: `http://<public_ip>:8000/`
- Dashboard:   `http://<public_ip>:8501/`
- CloudWatch dashboard: the name in `terraform output cloudwatch_dashboard`

## Free Tier

The defaults are chosen to stay inside the AWS Free Tier:

- **Instance:** `t2.micro` — 750 hrs/month free for 12 months (one instance running
  full-time fits). Only change to `t3.micro` in a Region where `t2.micro` is not
  offered; picking `t3.micro` in a Region that has `t2.micro` (e.g. `ap-south-1`)
  **is billed**.
- **Storage:** 20 GB `gp2` — under the 30 GB EBS Free Tier allowance.
- **Public IPv4:** AWS now charges ~$3.6/month for every public IPv4 address, but
  the Free Tier includes **750 hrs/month of public IPv4 free for 12 months**, which
  covers this host's one address. (This applies whether you use the Elastic IP or a
  plain auto-assigned IP — it's one address either way.)
- **S3 / CloudWatch:** this demo's tiny artifact + metric volume sits well within
  the always-free S3 (5 GB) and CloudWatch (10 custom metrics, 5 GB logs) limits.

`t2.micro` has only 1 GB RAM; the bootstrap adds a 2 GB swap file so training and
the dashboard run without being OOM-killed (a little slower, but fine for the demo).

> Free Tier eligibility depends on your account (the 12-month clock starts at
> sign-up; accounts created under the newer credit-based plan get $200 in credits
> instead). Check the **Billing → Free Tier** page, and set a **billing alarm**.

## Cost & teardown

With the Free Tier defaults this runs at **~$0** for an eligible account. Outside
Free Tier it is a few cents/hour. Either way, **destroy everything when done** so
nothing lingers:

```bash
cd infra
terraform destroy
```

## Security notes

- `admin_cidr` defaults to nothing on purpose — set it to your own `/32`. Never
  open SSH to `0.0.0.0/0`.
- The S3 bucket blocks all public access and is encrypted.
- The instance can be reached via SSM Session Manager without opening SSH, if you
  prefer (`aws ssm start-session --target <instance-id>`).
- Controlled test traffic must only ever target this, your own, host.
