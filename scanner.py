import json

import boto3
from botocore.exceptions import ClientError

s3 = boto3.client("s3")


def check_versioning(bucket):
    """Return True if versioning is enabled."""
    result = s3.get_bucket_versioning(Bucket=bucket)
    return result.get("Status") == "Enabled"


def check_public_access_block(bucket):
    """Return True if all 4 Block Public Access settings are on."""
    try:
        result = s3.get_public_access_block(Bucket=bucket)
        settings = result["PublicAccessBlockConfiguration"]
        return all(settings.values())
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            return False
        raise


def check_encryption(bucket):
    """Return the encryption type, e.g. 'AES256' or 'aws:kms'."""
    try:
        result = s3.get_bucket_encryption(Bucket=bucket)
        rule = result["ServerSideEncryptionConfiguration"]["Rules"][0]
        return rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
    except ClientError:
        return None


def check_public_policy(bucket):
    """Return True if the bucket policy makes the bucket public."""
    try:
        result = s3.get_bucket_policy_status(Bucket=bucket)
        return result["PolicyStatus"]["IsPublic"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return False
        raise


def scan_bucket(name):
    """Run all checks on one bucket and return a result dict."""
    result = {
        "bucket": name,
        "versioning": check_versioning(name),
        "block_public_access": check_public_access_block(name),
        "encryption": check_encryption(name),
        "public_policy": check_public_policy(name),
    }

    problems = []
    if not result["versioning"]:
        problems.append("versioning off")
    if not result["block_public_access"]:
        problems.append("Block Public Access off")
    if result["encryption"] is None:
        problems.append("no default encryption")
    if result["public_policy"]:
        problems.append("PUBLIC via bucket policy")
    result["problems"] = problems

    return result


def main():
    buckets = s3.list_buckets()["Buckets"]
    print(f"Scanning {len(buckets)} buckets...\n")

    report = []
    for bucket in buckets:
        result = scan_bucket(bucket["Name"])
        problems = result["problems"]
        status = "✅ OK" if not problems else "❌ " + ", ".join(problems)
        print(f"🪣 {result['bucket']}: {status}")
        report.append(result)

    with open("report.json", "w") as f:
        json.dump(report, f, indent=2)

    print("\nReport saved to report.json")


if __name__ == "__main__":
    main()