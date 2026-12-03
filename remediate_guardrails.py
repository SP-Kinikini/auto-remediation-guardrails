import argparse
import json
from datetime import datetime, timezone

try:
    import boto3
except ImportError:
    boto3 = None


SAMPLE_DRIFT_EVENTS = [
    {
        "event_id": "evt-9001",
        "control_id": "SOC2-CC6.7",
        "resource_type": "AWS::S3::Bucket",
        "resource_id": "staging-analytics-temp-02",
        "violation": "PublicAccessBlock disabled on S3 bucket",
    },
    {
        "event_id": "evt-9002",
        "control_id": "SOC2-CC6.6",
        "resource_type": "AWS::EC2::SecurityGroup",
        "resource_id": "sg-0a1b2c3d4e5f00002",
        "violation": "Unrestricted 0.0.0.0/0 ingress on TCP port 22",
    },
]


def remediate_s3_public_access(bucket_name: str, apply: bool) -> dict:
    """Enforce S3 Public Access Block via boto3 (or simulate in dry-run mode)."""
    action = (
        f"s3.put_public_access_block(Bucket='{bucket_name}', "
        "BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True)"
    )
    if apply:
        if boto3 is None:
            raise RuntimeError("boto3 is required when --apply is specified.")
        s3 = boto3.client("s3")
        s3.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        status = "REMEDIATED_LIVE"
    else:
        status = "DRY_RUN_SIMULATED"

    return {"status": status, "api_call": action}


def remediate_open_security_group(group_id: str, apply: bool) -> dict:
    """Revoke 0.0.0.0/0 SSH ingress on non-compliant Security Group."""
    action = f"ec2.revoke_security_group_ingress(GroupId='{group_id}', IpProtocol='tcp', FromPort=22, ToPort=22, CidrIp='0.0.0.0/0')"
    if apply:
        if boto3 is None:
            raise RuntimeError("boto3 is required when --apply is specified.")
        ec2 = boto3.client("ec2")
        ec2.revoke_security_group_ingress(
            GroupId=group_id,
            IpProtocol="tcp",
            FromPort=22,
            ToPort=22,
            CidrIp="0.0.0.0/0",
        )
        status = "REMEDIATED_LIVE"
    else:
        status = "DRY_RUN_SIMULATED"

    return {"status": status, "api_call": action}


def process_events(events: list[dict], apply: bool) -> list[dict]:
    audit_log = []
    for evt in events:
        rtype = evt["resource_type"]
        rid = evt["resource_id"]

        if rtype == "AWS::S3::Bucket":
            result = remediate_s3_public_access(rid, apply=apply)
        elif rtype == "AWS::EC2::SecurityGroup":
            result = remediate_open_security_group(rid, apply=apply)
        else:
            result = {"status": "ESCALATED_MANUAL_REVIEW", "api_call": "None"}

        audit_log.append({
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "event_id": evt["event_id"],
            "control_id": evt["control_id"],
            "resource": rid,
            "violation": evt["violation"],
            **result,
        })
    return audit_log


def main():
    parser = argparse.ArgumentParser(description="Automated GRC Guardrail Remediation Engine")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Execute live AWS remediation calls (defaults to safe --dry-run simulation).",
    )
    args = parser.parse_args()

    results = process_events(SAMPLE_DRIFT_EVENTS, apply=args.apply)
    output = {
        "execution_mode": "LIVE_APPLY" if args.apply else "DRY_RUN",
        "remediated_count": len(results),
        "audit_trail": results,
    }
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()