# 🛡️ AWS Nanny

A Python script that scans your AWS account for idle and wasted resources, then emails you an alert report.

## What it monitors

| Service | What is checked |
|---------|----------------|
| **EC2** | Instances stopped > 3 days \| Running with avg CPU < 5% |
| **RDS** | Stopped databases \| Idle by CPU |
| **Lambda** | Functions with zero invocations in 14 days |
| **S3** | Buckets with no requests in 30 days |

---

## Quick Setup (Mac / Linux)

### 1. Clone the repo
```bash
git clone https://github.com/YOUR_USERNAME/aws-nanny.git
cd aws-nanny
```

### 2. Install dependencies
```bash
pip3 install -r requirements.txt
```

### 3. Configure AWS credentials
```bash
aws configure
```
Enter your IAM Access Key, Secret, and region when prompted.

### 4. Set up your environment variables
```bash
cp .env.example .env
```
Open `.env` in any text editor and fill in your email address and region.

### 5. Load the .env and run
```bash
source .env
python3 aws_nanny.py
```

---

## Email Delivery Options

### Option A — AWS SES (recommended)
1. Go to AWS Console → Simple Email Service
2. Verify both your sender and recipient email addresses
3. In `.env` set `USE_SES=true`

### Option B — Gmail / SMTP
1. Create a Gmail App Password at https://myaccount.google.com/apppasswords
2. In `.env` set `USE_SES=false` and fill in your SMTP credentials

---

## Schedule Daily Runs

### Mac/Linux — Cron
```bash
crontab -e
# Add this line to run every day at 8 AM:
0 8 * * * cd ~/aws-nanny && source .env && python3 aws_nanny.py >> nanny.log 2>&1
```

### AWS Lambda + EventBridge (no machine needed)
1. Zip the script: `zip nanny.zip aws_nanny.py`
2. Create a Lambda function (Python 3.12, 256MB, 60s timeout)
3. Upload `nanny.zip`, set handler to `aws_nanny.main`
4. Add IAM role with `ReadOnlyAccess` + `CloudWatchReadOnlyAccess` + SES send permission
5. Create EventBridge rule: `cron(0 8 * * ? *)`

---

## Configuration

All thresholds are configurable via `.env`:

| Variable | Default | Description |
|----------|---------|-------------|
| `AWS_REGION` | `us-east-1` | Your AWS region |
| `STOPPED_DAYS` | `3` | Days stopped before alerting |
| `CPU_THRESHOLD` | `5.0` | Idle CPU % threshold |
| `METRIC_DAYS` | `7` | CloudWatch look-back window |
| `LAMBDA_IDLE_DAYS` | `14` | Lambda no-invocation window |
| `S3_IDLE_DAYS` | `30` | S3 no-request window |

---

## IAM Permissions Required

Attach these policies to your IAM user:

- `AmazonEC2ReadOnlyAccess`
- `AmazonRDSReadOnlyAccess`
- `AWSLambda_ReadOnlyAccess`
- `AmazonS3ReadOnlyAccess`
- `CloudWatchReadOnlyAccess`

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `NoCredentialsError` | Run `aws configure` again |
| `AccessDenied` | Check IAM policies are attached |
| Email not arriving | Check spam folder; verify SES email addresses |
| `botocore not found` | Run `pip3 install -r requirements.txt` |

---

## License

MIT — free to use and modify.
