# S3 Security Scanner

A Python tool that scans every Amazon S3 bucket in an AWS account and flags common security misconfigurations, the kind behind many real-world cloud data leaks.

## What it checks

| Check                    | Why it matters                                                       |
| ------------------------ | -------------------------------------------------------------------- |
| **Block Public Access**  | The main safety switch against accidental public exposure            |
| **Public bucket policy** | Uses AWS's own policy status to detect buckets made public by policy |
| **Default encryption**   | Confirms data is encrypted at rest (SSE-S3 or SSE-KMS)               |
| **Versioning**           | Protects against accidental deletion and ransomware                  |

## Sample output

```
Scanning 2 buckets...

🪣 example-logs-bucket: ❌ versioning off, Block Public Access off
🪣 example-app-bucket: ✅ OK

Report saved to report.json
```

The scan also writes a `report.json` file with the full results for each bucket.

## Requirements

- Python 3.10+
- AWS CLI v2
- An AWS identity with read-only S3 permissions

## Usage

```bash
# 1. Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux / macOS

# 2. Install dependencies
pip install -r requirements.txt

# 3. Sign in with temporary credentials
aws login

# 4. Run the scan
python scanner.py
```

## Security design

- **Read-only:** the scanner only calls `List` and `Get` APIs. It never changes buckets.
- **No long-term access keys:** it uses temporary credentials from `aws login`.
- **No sensitive output in Git:** `report.json` is excluded by `.gitignore`, because it contains real bucket names.

### Minimum IAM permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketVersioning",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketPolicyStatus"
      ],
      "Resource": "*"
    }
  ]
}
```

## Planned improvements

- [ ] Check S3 server access logging
- [ ] Check for bucket ACLs that grant public access
- [ ] Export a CSV report
- [ ] Run on a schedule with AWS Lambda + EventBridge and alert through SNS

## Author

Yogesh KC, learning cloud security on AWS.
