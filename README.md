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

Reports saved: report.json and report.csv
```

### Reports

The scan writes two files:

- **`report.json`**: full results for each bucket, easy to feed into other tools
- **`report.csv`**: one row per bucket, opens directly in Excel

Example `report.csv`:

| bucket              | versioning | block_public_access | encryption | public_policy | problems                                |
| ------------------- | ---------- | ------------------- | ---------- | ------------- | --------------------------------------- |
| example-app-bucket  | True       | True                | AES256     | False         | none                                    |
| example-logs-bucket | False      | False               | AES256     | False         | versioning off; Block Public Access off |

## Finding: secure defaults, with one gap

Testing a brand-new bucket with default settings showed:

- ✅ Block Public Access is **on** by default
- ✅ SSE-S3 encryption is **on** by default
- ❌ Versioning is **off** by default, so it must be enabled manually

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

- **Read-only:** the scanner only calls `List` and `Get` APIs. It never changes buckets, so it is safe to run on any account.
- **No long-term access keys:** it uses temporary credentials from `aws login`.
- **Careful error handling:** it catches only the errors it expects (such as a bucket with no Block Public Access
