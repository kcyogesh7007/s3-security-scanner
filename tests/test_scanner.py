import ast
import csv
import json
import re
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import Stubber

import scanner

ROOT = Path(__file__).parent.parent
BUCKET = "example-bucket"
OWNER = {"Grantee": {"Type": "CanonicalUser", "ID": "example-owner"}, "Permission": "FULL_CONTROL"}
GROUP = "http://acs.amazonaws.com/groups/global/"


@pytest.fixture
def s3():
    # Fake credentials: Stubber answers every call, so nothing reaches AWS
    return boto3.client(
        "s3", region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing"
    )


@pytest.fixture
def stub(s3):
    with Stubber(s3) as stubber:
        yield stubber
        stubber.assert_no_pending_responses()


def bpa(**changes):
    settings = dict.fromkeys(scanner.BLOCK_PUBLIC_ACCESS_SETTINGS, True)
    return {"PublicAccessBlockConfiguration": {**settings, **changes}}


def encryption(algorithm):
    rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algorithm}}
    return {"ServerSideEncryptionConfiguration": {"Rules": [rule]}}


def acl(*grants):
    extra = [{"Grantee": {"Type": "Group", "URI": GROUP + g}, "Permission": p} for g, p in grants]
    return {"Owner": {"ID": "example-owner"}, "Grants": [OWNER, *extra]}


# check name -> (function, S3 operation, response for a secure bucket)
SECURE = {
    "versioning": (scanner.check_versioning, "get_bucket_versioning", {"Status": "Enabled"}),
    "block_public_access": (scanner.check_public_access_block, "get_public_access_block", bpa()),
    "encryption": (scanner.check_encryption, "get_bucket_encryption", encryption("AES256")),
    "public_policy": (
        scanner.check_public_policy,
        "get_bucket_policy_status",
        {"PolicyStatus": {"IsPublic": False}},
    ),
    "public_acl": (scanner.check_public_acl, "get_bucket_acl", acl()),
}


def add_bucket(stub, bucket=BUCKET, **overrides):
    """Queue one response per check. An override is a response dict, or an error code."""
    for name, (_, operation, response) in SECURE.items():
        answer = overrides.get(name, response)
        if isinstance(answer, str):
            stub.add_client_error(operation, answer, expected_params={"Bucket": bucket})
        else:
            stub.add_response(operation, answer, {"Bucket": bucket})


@pytest.mark.parametrize(
    "name, response, expected",
    [
        # pass
        ("versioning", {"Status": "Enabled"}, True),
        ("block_public_access", bpa(), True),
        ("encryption", encryption("AES256"), "AES256"),
        ("encryption", encryption("aws:kms"), "aws:kms"),
        ("public_policy", {"PolicyStatus": {"IsPublic": False}}, False),
        ("public_acl", acl(), []),
        ("public_acl", {"Grants": []}, []),
        # log delivery is an AWS group, but not a public one
        (
            "public_acl",
            {
                "Grants": [
                    {
                        "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/s3/LogDelivery"},
                        "Permission": "WRITE",
                    }
                ]
            },
            [],
        ),
        # fail
        ("versioning", {}, False),
        ("versioning", {"Status": "Suspended"}, False),
        *[("block_public_access", bpa(**{s: False}), False) for s in scanner.BLOCK_PUBLIC_ACCESS_SETTINGS],
        ("block_public_access", {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}, False),
        ("public_policy", {"PolicyStatus": {"IsPublic": True}}, True),
        ("public_acl", acl(("AllUsers", "READ")), ["AllUsers:READ"]),
        ("public_acl", acl(("AuthenticatedUsers", "WRITE")), ["AuthenticatedUsers:WRITE"]),
        (
            "public_acl",
            acl(("AllUsers", "READ"), ("AuthenticatedUsers", "READ_ACP")),
            ["AllUsers:READ", "AuthenticatedUsers:READ_ACP"],
        ),
    ],
)
def test_check_result(s3, stub, name, response, expected):
    check, operation, _ = SECURE[name]
    stub.add_response(operation, response, {"Bucket": BUCKET})
    assert check(s3, BUCKET) == expected


@pytest.mark.parametrize(
    "name, code, expected",
    [
        ("block_public_access", "NoSuchPublicAccessBlockConfiguration", False),
        ("encryption", "ServerSideEncryptionConfigurationNotFoundError", None),
        ("public_policy", "NoSuchBucketPolicy", False),
    ],
)
def test_not_configured_error_is_an_answer(s3, stub, name, code, expected):
    check, operation, _ = SECURE[name]
    stub.add_client_error(operation, code)
    assert check(s3, BUCKET) is expected


@pytest.mark.parametrize("name", SECURE)
@pytest.mark.parametrize("code", ["AccessDenied", "NoSuchBucket"])
def test_other_errors_are_raised(s3, stub, name, code):
    check, operation, _ = SECURE[name]
    stub.add_client_error(operation, code)
    with pytest.raises(ClientError) as raised:
        check(s3, BUCKET)
    assert raised.value.response["Error"]["Code"] == code


def test_secure_bucket_is_ok(s3, stub):
    add_bucket(stub)
    result = scanner.scan_bucket(s3, BUCKET)
    assert result["problems"] == []
    assert result["errors"] == {}
    assert scanner.describe(result) == "✅ OK"


def test_insecure_bucket_reports_every_problem(s3, stub):
    add_bucket(
        stub,
        versioning={},
        block_public_access="NoSuchPublicAccessBlockConfiguration",
        encryption="ServerSideEncryptionConfigurationNotFoundError",
        public_policy={"PolicyStatus": {"IsPublic": True}},
        public_acl=acl(("AllUsers", "READ")),
    )
    result = scanner.scan_bucket(s3, BUCKET)
    assert result["problems"] == [
        "versioning off",
        "Block Public Access off",
        "no default encryption",
        "PUBLIC via bucket policy",
        "PUBLIC via ACL (AllUsers:READ)",
    ]
    assert result["errors"] == {}


@pytest.mark.parametrize("denied", SECURE)
def test_denied_check_is_unknown_and_the_rest_still_run(s3, stub, denied):
    add_bucket(stub, **{denied: "AccessDenied"})
    result = scanner.scan_bucket(s3, BUCKET)
    assert result[denied] == "unknown"
    assert result["errors"] == {denied: "AccessDenied"}
    assert result["problems"] == []  # unknown is not a finding...
    assert "OK" not in scanner.describe(result)  # ...and not a pass
    assert f"{denied} (AccessDenied)" in scanner.describe(result)
    assert all(result[name] != "unknown" for name in SECURE if name != denied)


def test_problem_and_unknown_are_both_shown(s3, stub):
    add_bucket(stub, versioning={}, public_acl="AccessDenied")
    text = scanner.describe(scanner.scan_bucket(s3, BUCKET))
    assert text == "❌ versioning off | ⚠️ unknown: public_acl (AccessDenied)"


def test_network_error_is_unknown(s3, stub, monkeypatch):
    def offline(s3, bucket):
        raise EndpointConnectionError(endpoint_url="https://example.invalid")

    monkeypatch.setattr(scanner, "CHECKS", {**scanner.CHECKS, "versioning": offline})
    for name in list(SECURE)[1:]:
        stub.add_response(SECURE[name][1], SECURE[name][2], {"Bucket": BUCKET})
    result = scanner.scan_bucket(s3, BUCKET)
    assert result["versioning"] == "unknown"
    assert result["errors"] == {"versioning": "EndpointConnectionError"}


def test_main_continues_past_a_denied_bucket(s3, stub, monkeypatch, tmp_path, capsys):
    names = ["example-denied-bucket", "example-app-bucket"]
    stub.add_response("list_buckets", {"Buckets": [{"Name": n} for n in names]}, {})
    add_bucket(stub, names[0], **dict.fromkeys(SECURE, "AccessDenied"))
    add_bucket(stub, names[1])
    monkeypatch.setattr(scanner.boto3, "client", lambda service: s3)
    monkeypatch.chdir(tmp_path)

    scanner.main()

    output = capsys.readouterr().out
    assert "- example-app-bucket: ✅ OK" in output
    assert "1 of 2 buckets could not be fully checked." in output

    report = json.loads(Path("report.json").read_text(encoding="utf-8"))
    assert [r["bucket"] for r in report] == names
    assert report[0]["errors"] == dict.fromkeys(SECURE, "AccessDenied")
    assert report[0]["problems"] == []

    with open("report.csv", newline="", encoding="utf-8") as f:
        denied, ok = csv.DictReader(f)
    assert denied["public_acl"] == "unknown"
    assert "public_acl (AccessDenied)" in denied["errors"]
    assert (ok["public_acl"], ok["problems"], ok["errors"]) == ("none", "none", "none")


def test_readme_policy_matches_the_calls_in_the_code():
    # IAM action names don't always match the API operation names
    actions = {
        "list_buckets": "s3:ListAllMyBuckets",
        "get_bucket_versioning": "s3:GetBucketVersioning",
        "get_public_access_block": "s3:GetBucketPublicAccessBlock",
        "get_bucket_encryption": "s3:GetEncryptionConfiguration",
        "get_bucket_policy_status": "s3:GetBucketPolicyStatus",
        "get_bucket_acl": "s3:GetBucketAcl",
    }
    tree = ast.parse((ROOT / "scanner.py").read_text(encoding="utf-8"))
    calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "s3"
    }
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    policy = json.loads(re.search(r"```json\n(\{.*?\n\})\n```", readme, re.S).group(1))
    allowed = [action for statement in policy["Statement"] for action in statement["Action"]]
    assert sorted(allowed) == sorted(actions[call] for call in calls)
