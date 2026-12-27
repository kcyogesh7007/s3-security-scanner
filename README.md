# S3 Security Scanner

A Python tool that scans every Amazon S3 bucket in an AWS account and flags common security misconfigurations, the kind behind many real-world cloud data leaks.

## What it checks

| Check                    | Why it matters                                                       |
| ------------------------ | -------------------------------------------------------------------- |
| **Block Public Access**  | The main safety switch against accidental public exposure            |
| **Public bucket policy** | Uses AWS's own policy status to detect buckets made public by policy |
| **Default encryption**   | Confirms data is encrypted at rest (SSE-S3 or SSE-KMS)               |
| **Versioning**           | Protects against accidental deletion and ransomware                  |
| **Bucket ACL**           | Finds grants to everyone (`AllUsers`) or any AWS account (`AuthenticatedUsers`) |

Each check ends in one of three ways:

- **Pass:** the check ran and found nothing wrong.
- **Finding:** the check ran and found a misconfiguration.
- **Unknown:** the check could not run, for example because access was denied. It is recorded with its AWS error code, and is never counted as a pass or a finding.

One failed check does not stop the scan. The other checks and buckets still run.

## Example output

The bucket names and results below are made up to show the format. They are not from a real scan.

```
Scanning 3 buckets...

- example-app-bucket: ✅ OK
- example-logs-bucket: ❌ versioning off, PUBLIC via ACL (AllUsers:READ)
- example-restricted-bucket: ⚠️ unknown: public_acl (AccessDenied)

1 of 3 buckets could not be fully checked.

Reports saved: report.json and report.csv
```

### Reports

The scan writes two files:

- **`report.json`**: full results for each bucket, easy to feed into other tools
- **`report.csv`**: one row per bucket, opens directly in Excel

`report.csv` for the example above:

| bucket                    | versioning | block_public_access | encryption | public_policy | public_acl    | problems                                       | errors                    |
| ------------------------- | ---------- | ------------------- | ---------- | ------------- | ------------- | ---------------------------------------------- | ------------------------- |
| example-app-bucket        | True       | True                | AES256     | False         | none          | none                                           | none                      |
| example-logs-bucket       | False      | True                | AES256     | False         | AllUsers:READ | versioning off; PUBLIC via ACL (AllUsers:READ) | none                      |
| example-restricted-bucket | True       | True                | AES256     | False         | unknown       | none                                           | public_acl (AccessDenied) |

## Finding: secure defaults, with one gap

Testing a brand-new bucket with default settings showed:

- ✅ Block Public Access is **on** by default
- ✅ SSE-S3 encryption is **on** by default
- ❌ Versioning is **off** by default, so it must be enabled manually

## Requirements

- Python 3.11+
- AWS CLI v2
- An AWS identity with the [read-only permissions](#iam-policy) below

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
- **Careful error handling:** a check treats only one specific AWS error as an answer, such as `NoSuchPublicAccessBlockConfiguration` meaning Block Public Access is not set up. Any other error is reported as unknown, so a failed check never looks like a pass.

### IAM policy

These are the only actions the scanner needs. A test compares this policy with the API calls in the code, so the two stay in step.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "S3SecurityScannerReadOnly",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketVersioning",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl"
      ],
      "Resource": "*"
    }
  ]
}
```

`Resource` is `*` because the scanner checks every bucket in the account. None of these actions can read the objects inside a bucket or change anything.

## Limitations

- It checks bucket settings only, not the ACLs of individual objects.
- It does not read the account-level Block Public Access setting, so a bucket can be flagged even when the account setting protects it.
- A public ACL grant is reported even if Block Public Access is currently overriding it.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests use botocore's `Stubber`, so they need no AWS account and never call AWS. GitHub Actions runs them on every push and pull request.
