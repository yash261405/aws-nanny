"""
AWS Nanny - Free Resource Monitor
Scans EC2, S3, RDS, and Lambda for idle/unused resources and sends an alert email.

Requirements:
    pip install boto3

Setup:
    1. Configure AWS credentials: aws configure
    2. Copy .env.example to .env and fill in your values
       OR edit the CONFIG section below directly
    3. Run: python3 aws_nanny.py

Thresholds (edit CONFIG below):
    - EC2: stopped for more than STOPPED_DAYS days → alert
    - EC2: running but CPU < CPU_THRESHOLD % (avg over METRIC_DAYS days) → idle alert
    - S3: bucket not accessed in S3_IDLE_DAYS days → alert
    - RDS: stopped for more than STOPPED_DAYS days → alert
    - RDS: CPU < CPU_THRESHOLD % (avg over METRIC_DAYS days) → idle alert
    - Lambda: not invoked in LAMBDA_IDLE_DAYS days → alert
"""

import boto3
import os
import json
import smtplib
from datetime import datetime, timezone, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

# ─────────────────────────────────────────────
# CONFIG — edit these or use .env file
# ─────────────────────────────────────────────
CONFIG = {
    "region":           os.environ.get("AWS_REGION", "us-east-1"),
    "email_to":         os.environ.get("EMAIL_TO", "you@example.com"),
    "email_from":       os.environ.get("EMAIL_FROM", "nanny@example.com"),
    "use_ses":          os.environ.get("USE_SES", "true").lower() == "true",
    # SMTP settings (only needed if use_ses = false)
    "smtp_host":        os.environ.get("SMTP_HOST", "smtp.gmail.com"),
    "smtp_port":        int(os.environ.get("SMTP_PORT", "587")),
    "smtp_user":        os.environ.get("SMTP_USER", ""),
    "smtp_pass":        os.environ.get("SMTP_PASS", ""),
    # Thresholds
    "stopped_days":     int(os.environ.get("STOPPED_DAYS", "3")),
    "cpu_threshold":    float(os.environ.get("CPU_THRESHOLD", "5.0")),
    "metric_days":      int(os.environ.get("METRIC_DAYS", "7")),
    "lambda_idle_days": int(os.environ.get("LAMBDA_IDLE_DAYS", "14")),
    "s3_idle_days":     int(os.environ.get("S3_IDLE_DAYS", "30")),
}

now = datetime.now(timezone.utc)


# ─────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────

def get_cloudwatch_metric_avg(cw, namespace, metric_name, dimensions, days):
    """Return average value of a CloudWatch metric over the past N days, or None."""
    try:
        resp = cw.get_metric_statistics(
            Namespace=namespace,
            MetricName=metric_name,
            Dimensions=dimensions,
            StartTime=now - timedelta(days=days),
            EndTime=now,
            Period=days * 86400,
            Statistics=["Average"],
        )
        datapoints = resp.get("Datapoints", [])
        if datapoints:
            return round(datapoints[0]["Average"], 2)
    except Exception:
        pass
    return None


def days_since(dt):
    """Return number of days since a datetime."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (now - dt).days


# ─────────────────────────────────────────────
# SCANNERS
# ─────────────────────────────────────────────

def scan_ec2(region, cw, stopped_days, cpu_threshold, metric_days):
    findings = []
    ec2 = boto3.client("ec2", region_name=region)

    try:
        resp = ec2.describe_instances()
    except Exception as e:
        return [{"type": "error", "service": "EC2", "message": str(e)}]

    for reservation in resp.get("Reservations", []):
        for inst in reservation.get("Instances", []):
            iid   = inst["InstanceId"]
            itype = inst.get("InstanceType", "?")
            state = inst["State"]["Name"]
            name  = next((t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"), iid)

            if state == "stopped":
                reason = inst.get("StateTransitionReason", "")
                try:
                    date_str = reason.split("(")[-1].rstrip(")")
                    stopped_at = datetime.strptime(date_str, "%Y-%m-%d %H:%M:%S GMT").replace(tzinfo=timezone.utc)
                    age = days_since(stopped_at)
                    if age > stopped_days:
                        findings.append({
                            "service": "EC2",
                            "resource": name,
                            "id": iid,
                            "type": itype,
                            "issue": f"Stopped for {age} days",
                            "severity": "high" if age > 14 else "medium",
                            "region": region,
                        })
                except Exception:
                    findings.append({
                        "service": "EC2",
                        "resource": name,
                        "id": iid,
                        "type": itype,
                        "issue": "Stopped (duration unknown)",
                        "severity": "medium",
                        "region": region,
                    })

            elif state == "running":
                avg_cpu = get_cloudwatch_metric_avg(
                    cw, "AWS/EC2", "CPUUtilization",
                    [{"Name": "InstanceId", "Value": iid}], metric_days,
                )
                if avg_cpu is not None and avg_cpu < cpu_threshold:
                    findings.append({
                        "service": "EC2",
                        "resource": name,
                        "id": iid,
                        "type": itype,
                        "issue": f"Running but idle (avg CPU: {avg_cpu}% over {metric_days}d)",
                        "severity": "medium",
                        "region": region,
                    })

    return findings


def scan_rds(region, cw, stopped_days, cpu_threshold, metric_days):
    findings = []
    rds = boto3.client("rds", region_name=region)

    try:
        resp = rds.describe_db_instances()
    except Exception as e:
        return [{"type": "error", "service": "RDS", "message": str(e)}]

    for db in resp.get("DBInstances", []):
        dbid    = db["DBInstanceIdentifier"]
        dbclass = db.get("DBInstanceClass", "?")
        engine  = db.get("Engine", "?")
        status  = db.get("DBInstanceStatus", "?")

        if status == "stopped":
            findings.append({
                "service": "RDS",
                "resource": dbid,
                "id": dbid,
                "type": f"{engine} / {dbclass}",
                "issue": "Stopped RDS instance (costs storage; may auto-start after 7 days)",
                "severity": "high",
                "region": region,
            })

        elif status == "available":
            avg_cpu = get_cloudwatch_metric_avg(
                cw, "AWS/RDS", "CPUUtilization",
                [{"Name": "DBInstanceIdentifier", "Value": dbid}], metric_days,
            )
            if avg_cpu is not None and avg_cpu < cpu_threshold:
                findings.append({
                    "service": "RDS",
                    "resource": dbid,
                    "id": dbid,
                    "type": f"{engine} / {dbclass}",
                    "issue": f"Running but idle (avg CPU: {avg_cpu}% over {metric_days}d)",
                    "severity": "medium",
                    "region": region,
                })

    return findings


def scan_lambda(region, cw, idle_days):
    findings = []
    lam = boto3.client("lambda", region_name=region)

    try:
        paginator = lam.get_paginator("list_functions")
        functions = []
        for page in paginator.paginate():
            functions.extend(page.get("Functions", []))
    except Exception as e:
        return [{"type": "error", "service": "Lambda", "message": str(e)}]

    for fn in functions:
        fname   = fn["FunctionName"]
        runtime = fn.get("Runtime", "?")

        invocations = get_cloudwatch_metric_avg(
            cw, "AWS/Lambda", "Invocations",
            [{"Name": "FunctionName", "Value": fname}], idle_days,
        )
        if invocations is None or invocations == 0:
            findings.append({
                "service": "Lambda",
                "resource": fname,
                "id": fname,
                "type": runtime,
                "issue": f"No invocations in the last {idle_days} days",
                "severity": "low",
                "region": region,
            })

    return findings


def scan_s3(region, cw, idle_days):
    findings = []
    s3 = boto3.client("s3", region_name=region)

    try:
        resp = s3.list_buckets()
    except Exception as e:
        return [{"type": "error", "service": "S3", "message": str(e)}]

    for bucket in resp.get("Buckets", []):
        bname      = bucket["Name"]
        created_at = bucket.get("CreationDate")

        if created_at and days_since(created_at) < idle_days:
            continue

        requests = get_cloudwatch_metric_avg(
            cw, "AWS/S3", "AllRequests",
            [
                {"Name": "BucketName", "Value": bname},
                {"Name": "FilterId",   "Value": "EntireBucket"},
            ],
            idle_days,
        )
        if requests is None or requests == 0:
            findings.append({
                "service": "S3",
                "resource": bname,
                "id": bname,
                "type": "bucket",
                "issue": f"No requests detected in {idle_days} days",
                "severity": "low",
                "region": "global",
            })

    return findings


# ─────────────────────────────────────────────
# EMAIL REPORT
# ─────────────────────────────────────────────

def build_html_report(findings, scanned_at):
    high   = [f for f in findings if f.get("severity") == "high"]
    medium = [f for f in findings if f.get("severity") == "medium"]
    low    = [f for f in findings if f.get("severity") == "low"]
    errors = [f for f in findings if f.get("type") == "error"]

    def rows(items):
        if not items:
            return "<tr><td colspan='5' style='color:#888;padding:8px'>None found</td></tr>"
        return "".join(
            f"<tr>"
            f"<td style='padding:6px 10px'>{f.get('service','')}</td>"
            f"<td style='padding:6px 10px'><code>{f.get('resource','')}</code></td>"
            f"<td style='padding:6px 10px;color:#666'>{f.get('type','')}</td>"
            f"<td style='padding:6px 10px'>{f.get('issue','')}</td>"
            f"<td style='padding:6px 10px;color:#888'>{f.get('region','')}</td>"
            f"</tr>"
            for f in items
        )

    table_style = "border-collapse:collapse;width:100%;font-size:13px"
    th_style    = "text-align:left;padding:6px 10px;background:#f5f5f5;border-bottom:1px solid #ddd"

    return f"""
<html><body style="font-family:Arial,sans-serif;max-width:900px;margin:auto;color:#222">
<h2 style="color:#c0392b">🛡️ AWS Nanny Report</h2>
<p style="color:#666">Scanned at {scanned_at} UTC &nbsp;|&nbsp; Region: {CONFIG['region']}</p>
<hr>
<h3>🔴 High severity ({len(high)})</h3>
<table style="{table_style}">
<tr><th style="{th_style}">Service</th><th style="{th_style}">Resource</th>
<th style="{th_style}">Type</th><th style="{th_style}">Issue</th><th style="{th_style}">Region</th></tr>
{rows(high)}
</table>
<h3>🟡 Medium severity ({len(medium)})</h3>
<table style="{table_style}">
<tr><th style="{th_style}">Service</th><th style="{th_style}">Resource</th>
<th style="{th_style}">Type</th><th style="{th_style}">Issue</th><th style="{th_style}">Region</th></tr>
{rows(medium)}
</table>
<h3>🔵 Low severity ({len(low)})</h3>
<table style="{table_style}">
<tr><th style="{th_style}">Service</th><th style="{th_style}">Resource</th>
<th style="{th_style}">Type</th><th style="{th_style}">Issue</th><th style="{th_style}">Region</th></tr>
{rows(low)}
</table>
{"<h3>⚠️ Errors</h3><ul>" + "".join(f"<li>{e['service']}: {e['message']}</li>" for e in errors) + "</ul>" if errors else ""}
<hr>
<p style="font-size:12px;color:#aaa">Generated by AWS Nanny — adjust thresholds in .env or CONFIG section.</p>
</body></html>
"""


def send_ses(subject, html_body, region):
    ses = boto3.client("ses", region_name=region)
    ses.send_email(
        Source=CONFIG["email_from"],
        Destination={"ToAddresses": [CONFIG["email_to"]]},
        Message={
            "Subject": {"Data": subject},
            "Body":    {"Html": {"Data": html_body}},
        },
    )
    print(f"[AWS Nanny] Email sent via SES to {CONFIG['email_to']}")


def send_smtp(subject, html_body):
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = CONFIG["email_from"]
    msg["To"]      = CONFIG["email_to"]
    msg.attach(MIMEText(html_body, "html"))

    with smtplib.SMTP(CONFIG["smtp_host"], CONFIG["smtp_port"]) as server:
        server.ehlo()
        server.starttls()
        server.login(CONFIG["smtp_user"], CONFIG["smtp_pass"])
        server.sendmail(CONFIG["email_from"], CONFIG["email_to"], msg.as_string())
    print(f"[AWS Nanny] Email sent via SMTP to {CONFIG['email_to']}")


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────

def main():
    region = CONFIG["region"]
    print(f"[AWS Nanny] Starting scan — region: {region}")

    cw = boto3.client("cloudwatch", region_name=region)

    findings = []
    findings += scan_ec2(region, cw, CONFIG["stopped_days"], CONFIG["cpu_threshold"], CONFIG["metric_days"])
    findings += scan_rds(region, cw, CONFIG["stopped_days"], CONFIG["cpu_threshold"], CONFIG["metric_days"])
    findings += scan_lambda(region, cw, CONFIG["lambda_idle_days"])
    findings += scan_s3(region, cw, CONFIG["s3_idle_days"])

    scanned_at = now.strftime("%Y-%m-%d %H:%M")
    total      = len([f for f in findings if f.get("type") != "error"])
    high_count = len([f for f in findings if f.get("severity") == "high"])

    print(f"[AWS Nanny] Scan complete. Found {total} issues ({high_count} high severity).")
    print(json.dumps(findings, indent=2, default=str))

    subject = f"[AWS Nanny] {total} idle resources found ({high_count} high) — {scanned_at}"
    html    = build_html_report(findings, scanned_at)

    if CONFIG["use_ses"]:
        send_ses(subject, html, region)
    else:
        send_smtp(subject, html)


if __name__ == "__main__":
    main()
