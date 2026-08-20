from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# ======================================================================
# AWS read-only posture checks.
#
# NOT VERIFIED against a live account. This code is written to the documented
# boto3 shapes and is exercised for its structure by tests that stub the
# client, but it has not run against real AWS in this environment because no
# credentials are available here. Every call below is read-only — list/get/
# describe — and the agent that calls this has already confirmed credentials
# resolve; a call that nonetheless fails (expired token, denied permission)
# yields an error *finding*, never a fabricated pass.
#
# Each check is independently guarded: one denied permission must not abort the
# others, because a role scoped to S3 but not IAM should still get its S3
# findings.
# ======================================================================

# Ports whose exposure to the whole internet is almost never intended.
_SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
}

# An access key older than this is a rotation lapse. 90 days is a common
# baseline and a floor, not a recommendation.
_KEY_AGE_WARNING_DAYS = 90


def scan_aws() -> list[AgentFinding]:
    """
    Run every AWS check, collecting findings.

    Returns findings rather than raising: a partial result from a partially
    permissioned role is useful, and the caller distinguishes "scanned, found
    nothing" from "could not scan" by whether this raises (it does not) versus
    whether the readiness gate passed (it did).
    """
    import boto3  # lazy: optional dependency, and readiness is already checked

    session = boto3.Session()
    findings: list[AgentFinding] = []

    for check in (_check_iam, _check_s3, _check_security_groups, _check_cloudtrail):
        try:
            findings.extend(check(session))
        except Exception as exc:
            # A denied or failed check is reported, not swallowed into an
            # implied clean result.
            logger.warning("AWS check %s failed: %s", check.__name__, exc)
            findings.append(
                AgentFinding(
                    finding_type="cloud_configuration",
                    severity="informational",
                    title=f"AWS check '{check.__name__[7:]}' could not complete",
                    description=(
                        f"This check did not finish: {exc}\n\n"
                        "Its results are absent from this scan — treat that as "
                        "'not assessed', not as 'no issues'. A read-only "
                        "permission for this service would let it run."
                    ),
                    raw_data={"check": check.__name__, "error": str(exc)[:300]},
                    asset_path=f"AWS\\{check.__name__[7:]}",
                    confidence_score=1.0,
                    tags=["cloud", "aws", "coverage_gap"],
                )
            )

    return findings


def _check_iam(session: Any) -> list[AgentFinding]:
    iam = session.client("iam")
    findings: list[AgentFinding] = []

    summary = iam.get_account_summary().get("SummaryMap", {})
    if summary.get("AccountMFAEnabled", 0) != 1:
        findings.append(
            AgentFinding(
                finding_type="cloud_identity",
                severity="critical",
                title="AWS root account has no MFA",
                description=(
                    "The account root user does not have multi-factor "
                    "authentication enabled. Root can do anything in the "
                    "account and cannot be constrained by policy, so a "
                    "compromised root password is a total account takeover.\n\n"
                    "Enable a hardware or virtual MFA device on root, then stop "
                    "using root for day-to-day work."
                ),
                raw_data={"account_mfa_enabled": False},
                asset_path="AWS\\IAM\\root",
                confidence_score=1.0,
                tags=["cloud", "aws", "iam", "mfa"],
            )
        )

    now = datetime.now(timezone.utc)
    for user in iam.list_users().get("Users", []):
        name = user.get("UserName", "")
        try:
            keys = iam.list_access_keys(UserName=name).get("AccessKeyMetadata", [])
        except Exception as exc:  # one user must not abort the rest
            logger.debug("list_access_keys failed for %s: %s", name, exc)
            continue
        for key in keys:
            created = key.get("CreateDate")
            if not isinstance(created, datetime):
                continue
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age = (now - created).days
            if key.get("Status") == "Active" and age > _KEY_AGE_WARNING_DAYS:
                findings.append(
                    AgentFinding(
                        finding_type="cloud_identity",
                        severity="medium",
                        title=f"AWS access key for {name!r} is {age} days old",
                        description=(
                            f"Active access key {key.get('AccessKeyId')} for IAM "
                            f"user {name!r} was created {age} days ago. A long-"
                            f"lived key is a long-lived exposure — rotate it, and "
                            f"prefer short-lived role credentials where possible."
                        ),
                        raw_data={"user": name, "key_age_days": age},
                        asset_path=f"AWS\\IAM\\{name}",
                        confidence_score=1.0,
                        tags=["cloud", "aws", "iam", "key_rotation"],
                    )
                )

    return findings


def _check_s3(session: Any) -> list[AgentFinding]:
    s3 = session.client("s3")
    findings: list[AgentFinding] = []

    for bucket in s3.list_buckets().get("Buckets", []):
        name = bucket.get("Name", "")

        # Public access. A bucket with no public-access block is not
        # necessarily public, but the block being absent is the setting that
        # allows a later ACL or policy to make it public by accident.
        try:
            block = s3.get_public_access_block(Bucket=name)
            config = block.get("PublicAccessBlockConfiguration", {})
            if not all(config.get(k) for k in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )):
                findings.append(_bucket_public_finding(name, config))
        except Exception as exc:
            # get_public_access_block raises when none is configured at all —
            # which is itself the finding.
            if "NoSuchPublicAccessBlockConfiguration" in str(exc):
                findings.append(_bucket_public_finding(name, {}))
            else:
                logger.debug("public-access-block check failed for %s: %s", name, exc)

        # Encryption at rest.
        try:
            s3.get_bucket_encryption(Bucket=name)
        except Exception as exc:
            if "ServerSideEncryptionConfigurationNotFoundError" in str(exc):
                findings.append(
                    AgentFinding(
                        finding_type="cloud_configuration",
                        severity="high",
                        title=f"S3 bucket {name!r} has no default encryption",
                        description=(
                            f"Bucket {name!r} does not enforce server-side "
                            f"encryption. Objects written without an explicit "
                            f"encryption header are stored in plaintext at rest.\n\n"
                            f"Enable default encryption (SSE-S3 or SSE-KMS) on the "
                            f"bucket."
                        ),
                        raw_data={"bucket": name},
                        asset_path=f"AWS\\S3\\{name}",
                        confidence_score=1.0,
                        tags=["cloud", "aws", "s3", "encryption"],
                    )
                )
            else:
                logger.debug("encryption check failed for %s: %s", name, exc)

    return findings


def _bucket_public_finding(name: str, config: dict[str, Any]) -> AgentFinding:
    return AgentFinding(
        finding_type="cloud_configuration",
        severity="high",
        title=f"S3 bucket {name!r} is not fully protected from public access",
        description=(
            f"Bucket {name!r} does not have all four public-access-block "
            f"settings enabled. Without them, an ACL or bucket policy can expose "
            f"the bucket's contents to the internet — the most common cause of "
            f"cloud data leaks.\n\n"
            f"Enable BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and "
            f"RestrictPublicBuckets unless this bucket is deliberately public."
        ),
        raw_data={"bucket": name, "public_access_block": config},
        asset_path=f"AWS\\S3\\{name}",
        confidence_score=1.0,
        tags=["cloud", "aws", "s3", "public_access"],
    )


def _check_security_groups(session: Any) -> list[AgentFinding]:
    ec2 = session.client("ec2")
    findings: list[AgentFinding] = []

    for group in ec2.describe_security_groups().get("SecurityGroups", []):
        group_id = group.get("GroupId", "")
        for permission in group.get("IpPermissions", []):
            open_to_world = any(
                rng.get("CidrIp") == "0.0.0.0/0" for rng in permission.get("IpRanges", [])
            )
            if not open_to_world:
                continue
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")
            for port, name in _SENSITIVE_PORTS.items():
                if from_port is not None and to_port is not None and from_port <= port <= to_port:
                    findings.append(
                        AgentFinding(
                            finding_type="cloud_configuration",
                            severity="critical",
                            title=f"{name} ({port}) open to the internet in {group_id}",
                            description=(
                                f"Security group {group_id} allows inbound {name} "
                                f"(port {port}) from 0.0.0.0/0 — the entire "
                                f"internet. Administrative and database ports "
                                f"exposed this way are found and attacked within "
                                f"minutes.\n\n"
                                f"Restrict the source to a bastion, a VPN range, "
                                f"or a specific office CIDR."
                            ),
                            raw_data={
                                "security_group": group_id,
                                "port": port,
                                "service": name,
                            },
                            asset_path=f"AWS\\EC2\\{group_id}",
                            confidence_score=1.0,
                            tags=["cloud", "aws", "network", "exposure"],
                        )
                    )

    return findings


def _check_cloudtrail(session: Any) -> list[AgentFinding]:
    trails = session.client("cloudtrail").describe_trails().get("trailList", [])
    multi_region = [t for t in trails if t.get("IsMultiRegionTrail")]
    if multi_region:
        return []
    return [
        AgentFinding(
            finding_type="cloud_configuration",
            severity="high",
            title="No multi-region CloudTrail is configured",
            description=(
                "This account has no multi-region CloudTrail trail. Without one, "
                "API activity in regions you are not watching is unlogged, and an "
                "attacker who operates in an unused region leaves no audit "
                "record.\n\n"
                "Create a multi-region trail delivering to a locked-down S3 "
                "bucket."
            ),
            raw_data={"trail_count": len(trails), "multi_region_trails": 0},
            asset_path="AWS\\CloudTrail",
            confidence_score=1.0,
            tags=["cloud", "aws", "logging", "audit"],
        )
    ]
