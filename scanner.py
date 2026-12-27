import csv
import json

import boto3
from botocore.exceptions import BotoCoreError, ClientError

UNKNOWN = "unknown"

BLOCK_PUBLIC_ACCESS_SETTINGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)

# ACL grantees that mean "everyone" and "anyone with an AWS account"
PUBLIC_GROUPS = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}


def check_versioning(s3, bucket):
    """Return True if versioning is enabled."""
    result = s3.get_bucket_versioning(Bucket=bucket)
    return result.get("Status") == "Enabled"


def check_public_access_block(s3, bucket):
    """Return True if all 4 Block Public Access settings are on."""
    try:
        result = s3.get_public_access_block(Bucket=bucket)
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return False
        raise
    settings = result["PublicAccessBlockConfiguration"]
    # By name, so a setting missing from the response counts as off
    return all(settings.get(name) is True for name in BLOCK_PUBLIC_ACCESS_SETTINGS)


def check_encryption(s3, bucket):
    """Return the encryption type, e.g. 'AES256' or 'aws:kms', or None if there is none."""
    try:
        result = s3.get_bucket_encryption(Bucket=bucket)
    except ClientError as error:
        if error.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
            return None
        raise
    rule = result["ServerSideEncryptionConfiguration"]["Rules"][0]
    return rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]


def check_public_policy(s3, bucket):
    """Return True if the bucket policy makes the bucket public."""
    try:
        result = s3.get_bucket_policy_status(Bucket=bucket)
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return False
        raise
    return result["PolicyStatus"]["IsPublic"]


def check_public_acl(s3, bucket):
    """Return the ACL grants to public groups, e.g. ['AllUsers:READ']. Empty if there are none."""
    result = s3.get_bucket_acl(Bucket=bucket)
    return [
        f"{PUBLIC_GROUPS[grant['Grantee']['URI']]}:{grant['Permission']}"
        for grant in result.get("Grants", [])
        if grant["Grantee"].get("URI") in PUBLIC_GROUPS
    ]


CHECKS = {
    "versioning": check_versioning,
    "block_public_access": check_public_access_block,
    "encryption": check_encryption,
    "public_policy": check_public_policy,
    "public_acl": check_public_acl,
}


def find_problems(result):
    """List the misconfigurations in a result. A check that is "unknown" is never one."""
    problems = []
    if result["versioning"] is False:
        problems.append("versioning off")
    if result["block_public_access"] is False:
        problems.append("Block Public Access off")
    if result["encryption"] is None:
        problems.append("no default encryption")
    if result["public_policy"] is True:
        problems.append("PUBLIC via bucket policy")
    if result["public_acl"] and result["public_acl"] != UNKNOWN:
        problems.append("PUBLIC via ACL (" + ", ".join(result["public_acl"]) + ")")
    return problems


def scan_bucket(s3, name):
    """Run every check on one bucket and return a result dict.

    A check that fails is recorded as "unknown", with the reason in "errors",
    and the remaining checks still run.
    """
    result = {"bucket": name}
    errors = {}
    for check_name, check in CHECKS.items():
        try:
            result[check_name] = check(s3, name)
        except ClientError as error:
            result[check_name] = UNKNOWN
            errors[check_name] = error.response["Error"]["Code"]
        except BotoCoreError as error:
            # Network problems and similar never reach AWS, so there is no AWS error code
            result[check_name] = UNKNOWN
            errors[check_name] = type(error).__name__

    result["problems"] = find_problems(result)
    result["errors"] = errors
    return result


def format_errors(errors):
    return [f"{check} ({code})" for check, code in errors.items()]


def describe(result):
    """One-line status. "OK" only if every check ran and found nothing."""
    parts = []
    if result["problems"]:
        parts.append("❌ " + ", ".join(result["problems"]))
    if result["errors"]:
        parts.append("⚠️ unknown: " + ", ".join(format_errors(result["errors"])))
    return " | ".join(parts) or "✅ OK"


def save_json(report, filename="report.json"):
    """Save the scan results as a JSON file."""
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)


def save_csv(report, filename="report.csv"):
    """Save the scan results as a CSV file (opens in Excel)."""
    columns = ["bucket", *CHECKS, "problems", "errors"]

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        for row in report:
            row_copy = dict(row)
            if row["public_acl"] != UNKNOWN:
                row_copy["public_acl"] = "; ".join(row["public_acl"]) or "none"
            if row["encryption"] is None:
                row_copy["encryption"] = "none"
            row_copy["problems"] = "; ".join(row["problems"]) or "none"
            row_copy["errors"] = "; ".join(format_errors(row["errors"])) or "none"
            writer.writerow(row_copy)


def main():
    s3 = boto3.client("s3")
    buckets = s3.list_buckets()["Buckets"]
    print(f"Scanning {len(buckets)} buckets...\n")

    report = []
    for bucket in buckets:
        result = scan_bucket(s3, bucket["Name"])
        print(f"- {result['bucket']}: {describe(result)}")
        report.append(result)

    incomplete = sum(1 for result in report if result["errors"])
    if incomplete:
        print(f"\n{incomplete} of {len(report)} buckets could not be fully checked.")

    save_json(report)
    save_csv(report)
    print("\nReports saved: report.json and report.csv")


if __name__ == "__main__":
    main()
