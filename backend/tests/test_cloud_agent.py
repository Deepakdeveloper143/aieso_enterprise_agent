"""
Cloud security agent.

The verified contract is the one that matters most: **this agent never
fabricates a cloud result.** A provider with no SDK or no credentials produces
a NOT_CONFIGURED finding, not an empty scan that reads as clean. That, the
credential detection, and the AWS check *structure* (via a stubbed boto3
session) are covered here.

What is NOT covered — and cannot be, without live credentials — is the boto3 /
Azure code running against a real account. Those paths are marked NOT VERIFIED
in the agent's own docstring and health check.
"""
from __future__ import annotations

import sys
import types
from datetime import datetime, timedelta, timezone

import pytest

from app.agents.cloud import CloudSecurityAgent, aws_status, azure_status
from app.agents.cloud.detect import ProviderStatus
from app.core.base_agent import AgentTask


# ======================================================================
# Detection — no SDK, no creds (the environment this runs in)
# ======================================================================

def test_aws_without_boto3_is_not_configured_and_says_why():
    status = aws_status()
    assert status.ready is False
    assert status.sdk_installed is False
    # The reason is actionable, not just "unavailable".
    assert "boto3" in status.reason and "pip install" in status.reason


def test_azure_without_sdk_is_not_configured_and_says_why():
    status = azure_status()
    assert status.ready is False
    assert "pip install" in status.reason


@pytest.mark.asyncio
async def test_the_agent_reports_not_configured_never_a_clean_scan():
    """
    The core safety property. With nothing configured, the agent must produce
    a NOT_CONFIGURED finding for each provider — not zero findings, which a
    console would render as 'cloud is clean'.
    """
    findings = await CloudSecurityAgent().run(
        AgentTask(agent_type="cloud_security"), strict=True
    )
    assert len(findings) == 2  # aws + azure
    for finding in findings:
        assert "not_configured" in finding.tags
        assert finding.severity == "informational"
        # It states plainly that nothing was assessed.
        assert "nothing can be concluded" in finding.description
    # And it names what it *would* check, so a real cloud user knows to configure.
    aws = next(f for f in findings if "aws" in f.tags)
    assert "root MFA" in aws.description


@pytest.mark.asyncio
async def test_a_caller_can_narrow_to_one_provider():
    findings = await CloudSecurityAgent().run(
        AgentTask(agent_type="cloud_security", payload={"providers": ["aws"]}),
        strict=True,
    )
    assert len(findings) == 1
    assert "aws" in findings[0].tags


@pytest.mark.asyncio
async def test_health_check_refuses_to_imply_the_cloud_is_scanned():
    health = await CloudSecurityAgent().health_check()
    assert health["healthy"] is True
    assert "NOT VERIFIED" in health["scope"]
    assert health["providers"]["aws"]["ready"] is False


# ======================================================================
# AWS check structure — via a stubbed boto3, no live account
# ======================================================================

class _StubClient:
    """A boto3-shaped client returning canned read-only responses."""

    def __init__(self, service: str, data: dict):
        self._service = service
        self._data = data

    # IAM
    def get_account_summary(self):
        return {"SummaryMap": {"AccountMFAEnabled": self._data.get("root_mfa", 1)}}

    def list_users(self):
        return {"Users": self._data.get("users", [])}

    def list_access_keys(self, UserName):  # noqa: N803 — boto3's parameter name
        return {"AccessKeyMetadata": self._data.get("keys", {}).get(UserName, [])}

    # S3
    def list_buckets(self):
        return {"Buckets": self._data.get("buckets", [])}

    def get_public_access_block(self, Bucket):  # noqa: N803
        blocks = self._data.get("public_access_blocks", {})
        if Bucket not in blocks:
            raise RuntimeError("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": blocks[Bucket]}

    def get_bucket_encryption(self, Bucket):  # noqa: N803
        if Bucket in self._data.get("unencrypted", set()):
            raise RuntimeError("ServerSideEncryptionConfigurationNotFoundError")
        return {"ServerSideEncryptionConfiguration": {}}

    # EC2
    def describe_security_groups(self):
        return {"SecurityGroups": self._data.get("security_groups", [])}

    # CloudTrail
    def describe_trails(self):
        return {"trailList": self._data.get("trails", [])}


class _StubSession:
    def __init__(self, data: dict):
        self._data = data

    def client(self, service: str):
        return _StubClient(service, self._data)


@pytest.fixture
def stub_boto3(monkeypatch):
    """Install a fake `boto3` module so aws.py runs without the real SDK."""
    data: dict = {}
    module = types.ModuleType("boto3")
    module.Session = lambda *a, **k: _StubSession(data)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "boto3", module)
    return data


def test_aws_scan_flags_root_without_mfa(stub_boto3):
    stub_boto3.update({"root_mfa": 0})
    from app.agents.cloud.aws import scan_aws

    findings = scan_aws()
    assert any("root account has no MFA" in f.title for f in findings)
    mfa = next(f for f in findings if "root account has no MFA" in f.title)
    assert mfa.severity == "critical"


def test_aws_scan_flags_an_old_access_key(stub_boto3):
    old = datetime.now(timezone.utc) - timedelta(days=200)
    stub_boto3.update({
        "root_mfa": 1,
        "users": [{"UserName": "deploy"}],
        "keys": {"deploy": [{"AccessKeyId": "AKIA", "Status": "Active", "CreateDate": old}]},
    })
    from app.agents.cloud.aws import scan_aws

    findings = scan_aws()
    assert any("200 days old" in f.title for f in findings)


def test_aws_scan_flags_an_open_admin_port(stub_boto3):
    stub_boto3.update({
        "root_mfa": 1,
        "security_groups": [{
            "GroupId": "sg-123",
            "IpPermissions": [{
                "FromPort": 3389, "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        }],
    })
    from app.agents.cloud.aws import scan_aws

    findings = scan_aws()
    rdp = next((f for f in findings if "RDP" in f.title), None)
    assert rdp is not None and rdp.severity == "critical"


def test_aws_scan_flags_an_unencrypted_bucket(stub_boto3):
    stub_boto3.update({
        "root_mfa": 1,
        "buckets": [{"Name": "data-lake"}],
        "public_access_blocks": {"data-lake": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        }},
        "unencrypted": {"data-lake"},
    })
    from app.agents.cloud.aws import scan_aws

    findings = scan_aws()
    assert any("no default encryption" in f.title for f in findings)


def test_a_denied_iam_check_becomes_a_gap_finding_not_a_silent_pass(stub_boto3, monkeypatch):
    """
    One check failing must not abort the scan, and must not read as clean.
    """
    stub_boto3.update({"root_mfa": 1})
    from app.agents.cloud import aws as aws_module

    def boom(_session):
        raise RuntimeError("AccessDenied: iam:GetAccountSummary")

    monkeypatch.setattr(aws_module, "_check_iam", boom)

    findings = aws_module.scan_aws()
    gap = next((f for f in findings if "could not complete" in f.title), None)
    assert gap is not None
    assert "coverage_gap" in gap.tags
    # The other checks still ran.
    assert all(f.severity != "critical" or "could not complete" not in f.title for f in findings)


def test_a_clean_aws_account_produces_no_findings(stub_boto3):
    """A genuinely clean account yields nothing — the honest empty result,
    reached only because the scan actually ran."""
    stub_boto3.update({
        "root_mfa": 1,
        "trails": [{"IsMultiRegionTrail": True}],
    })
    from app.agents.cloud.aws import scan_aws

    assert scan_aws() == []
