#!/usr/bin/env python3
"""
Control: SQS Queue Has Server-Side Encryption Enabled
Checks every SQS queue in every enabled region for server-side encryption.
SQS supports two SSE modes, and either one satisfies this control:
  1. SSE-KMS  -> "KmsMasterKeyId" attribute is set (customer/AWS managed KMS key)
  2. SSE-SQS  -> "SqsManagedSseEnabled" attribute is "true" (AWS-managed, no KMS)
A queue is non-compliant only if neither is set.
"""

import boto3
import argparse
import csv
from tqdm import tqdm
from botocore.exceptions import ClientError

CONTROL_NAME = "SQS Queue Has Server-Side Encryption Enabled"

# ==================================================
# AUTH
# ==================================================
def get_session(role_arn=None):
    if role_arn:
        base = boto3.Session()
        sts = base.client("sts")
        assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName="control-audit")
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    return boto3.Session()


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


# ==================================================
# REGIONS
# ==================================================
def get_regions(session):
    ec2 = session.client("ec2", region_name="us-east-1")
    regions = ec2.describe_regions(AllRegions=True)["Regions"]
    return [
        r["RegionName"]
        for r in regions
        if r.get("OptInStatus") in ["opt-in-not-required", "opted-in"]
    ]


# ==================================================
# HELPERS
# ==================================================
def classify_error(e):
    """Map a ClientError to a short, human-readable skip reason."""
    code = e.response.get("Error", {}).get("Code", "Unknown")
    mapping = {
        "AccessDenied": "Access denied - insufficient permissions",
        "AuthFailure": "Authentication failure",
        "UnauthorizedOperation": "Not authorized for this operation",
        "Throttling": "Request throttled by AWS",
        "QueueDoesNotExist": "Queue not found (may have been deleted mid-scan)",
        "InvalidAttributeName": "Invalid attribute requested",
    }
    return mapping.get(code, f"Error: {code}")


def evaluate_encryption(kms_key_id, sqs_managed_sse):
    """
    Returns (status, encryption_type, evidence) for a queue.
    Compliant if EITHER SSE-KMS or SSE-SQS (AWS managed) is enabled.
    """
    kms_key_id = (kms_key_id or "").strip()
    sqs_managed_sse = (sqs_managed_sse or "").strip().lower()

    if kms_key_id:
        return "COMPLIANT", "SSE-KMS", f"Encrypted with KMS key: {kms_key_id}"

    if sqs_managed_sse == "true":
        return "COMPLIANT", "SSE-SQS", "Encrypted with AWS-managed SQS SSE (SqsManagedSseEnabled=true)"

    return "NON_COMPLIANT", "None", "No SSE-KMS key and SqsManagedSseEnabled is not 'true' - queue is not encrypted at rest"


# ==================================================
# CONTROL LOGIC
# ==================================================
def check_control(session):
    account_id = get_account_id(session)
    regions = get_regions(session)

    results = []
    total_checked = 0
    compliant = 0
    non_compliant = 0
    skipped = 0

    print(f"\nRegions to Scan: {len(regions)}\n")

    for region in tqdm(regions, desc="Scanning Regions"):
        try:
            client = session.client("sqs", region_name=region)
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "QueueUrl": "N/A", "QueueArn": "N/A",
                "EncryptionType": "N/A", "Status": "SKIPPED", "Evidence": classify_error(e),
            })
            continue

        # 1. List queues (paginated)
        try:
            queue_urls = []
            paginator = client.get_paginator("list_queues")
            for page in paginator.paginate():
                queue_urls.extend(page.get("QueueUrls", []))
        except ClientError as e:
            skipped += 1
            results.append({
                "Region": region, "QueueUrl": "N/A", "QueueArn": "N/A",
                "EncryptionType": "N/A", "Status": "SKIPPED",
                "Evidence": f"Could not list queues - {classify_error(e)}",
            })
            continue

        if not queue_urls:
            continue

        for queue_url in queue_urls:
            total_checked += 1

            # 2. Get queue attributes relevant to SSE + ARN for reporting
            try:
                attrs = client.get_queue_attributes(
                    QueueUrl=queue_url,
                    AttributeNames=["KmsMasterKeyId", "SqsManagedSseEnabled", "QueueArn"],
                ).get("Attributes", {})
            except ClientError as e:
                skipped += 1
                results.append({
                    "Region": region, "QueueUrl": queue_url, "QueueArn": "N/A",
                    "EncryptionType": "N/A", "Status": "SKIPPED",
                    "Evidence": f"Could not fetch queue attributes - {classify_error(e)}",
                })
                continue

            queue_arn = attrs.get("QueueArn", "N/A")
            kms_key_id = attrs.get("KmsMasterKeyId", "")
            sqs_managed_sse = attrs.get("SqsManagedSseEnabled", "")

            status, enc_type, evidence = evaluate_encryption(kms_key_id, sqs_managed_sse)

            if status == "COMPLIANT":
                compliant += 1
            else:
                non_compliant += 1

            results.append({
                "Region": region, "QueueUrl": queue_url, "QueueArn": queue_arn,
                "EncryptionType": enc_type, "Status": status, "Evidence": evidence,
            })

    return results, total_checked, compliant, non_compliant, skipped


# ==================================================
# CSV
# ==================================================
def write_csv(account_id, results):
    filename = f"sqs_queue_sse_{account_id}.csv"
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["Account", "Region", "QueueUrl", "QueueArn", "EncryptionType", "Status", "Evidence"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow({"Account": account_id, **row})
    return filename


# ==================================================
# MAIN
# ==================================================
def main():
    parser = argparse.ArgumentParser(description=CONTROL_NAME)
    parser.add_argument("-R", "--role-arn", help="IAM Role ARN to assume", default=None)
    args = parser.parse_args()

    session = get_session(args.role_arn)
    account_id = get_account_id(session)

    print("=" * 60)
    print(f"CONTROL: {CONTROL_NAME}")
    print(f"ACCOUNT: {account_id}")
    print("=" * 60)

    results, total_checked, compliant, non_compliant, skipped = check_control(session)
    overall = "COMPLIANT" if non_compliant == 0 else "NON_COMPLIANT"
    csv_file = write_csv(account_id, results)

    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Control Name     : {CONTROL_NAME}")
    print(f"Account          : {account_id}")
    print(f"Total Checked    : {total_checked}")
    print(f"Compliant        : {compliant}")
    print(f"Non-Compliant    : {non_compliant}")
    print(f"Skipped          : {skipped}")
    print(f"Overall Status   : {overall}")
    print(f"CSV Generated    : {csv_file}")
    print("=" * 60)


if __name__ == "__main__":
    main()