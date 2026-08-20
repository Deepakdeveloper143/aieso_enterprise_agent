from __future__ import annotations

import logging
import os
from typing import Any

from app.core.base_agent import AgentFinding

logger = logging.getLogger(__name__)

# ======================================================================
# Azure read-only posture checks.
#
# NOT VERIFIED against a live subscription. Written to the documented Azure SDK
# shapes and structurally exercised by stubbed tests, but not run against real
# Azure here — no credentials are available in this environment. Every call is
# read-only, and a failure yields an error finding, never a fabricated pass.
# ======================================================================


def scan_azure() -> list[AgentFinding]:
    """Run every Azure check with a service-principal credential."""
    from azure.identity import ClientSecretCredential
    from azure.mgmt.storage import StorageManagementClient

    credential = ClientSecretCredential(
        tenant_id=os.environ["AZURE_TENANT_ID"],
        client_id=os.environ["AZURE_CLIENT_ID"],
        client_secret=os.environ["AZURE_CLIENT_SECRET"],
    )
    subscription_id = os.environ["AZURE_SUBSCRIPTION_ID"]

    findings: list[AgentFinding] = []
    for check, args in (
        (_check_storage, (credential, subscription_id, StorageManagementClient)),
        (_check_security_center, (credential, subscription_id)),
    ):
        try:
            findings.extend(check(*args))
        except Exception as exc:
            logger.warning("Azure check %s failed: %s", check.__name__, exc)
            findings.append(
                AgentFinding(
                    finding_type="cloud_configuration",
                    severity="informational",
                    title=f"Azure check '{check.__name__[7:]}' could not complete",
                    description=(
                        f"This check did not finish: {exc}\n\n"
                        "Its results are absent — treat that as 'not assessed', "
                        "not 'no issues'. A Reader or Security Reader role would "
                        "let it run."
                    ),
                    raw_data={"check": check.__name__, "error": str(exc)[:300]},
                    asset_path=f"Azure\\{check.__name__[7:]}",
                    confidence_score=1.0,
                    tags=["cloud", "azure", "coverage_gap"],
                )
            )

    return findings


def _check_storage(
    credential: Any, subscription_id: str, client_cls: Any
) -> list[AgentFinding]:
    client = client_cls(credential, subscription_id)
    findings: list[AgentFinding] = []

    for account in client.storage_accounts.list():
        name = getattr(account, "name", "")

        # Public blob access. When enabled, a container can be set to allow
        # anonymous read — the Azure equivalent of a public S3 bucket.
        if getattr(account, "allow_blob_public_access", None) is True:
            findings.append(
                AgentFinding(
                    finding_type="cloud_configuration",
                    severity="high",
                    title=f"Azure storage account {name!r} allows public blob access",
                    description=(
                        f"Storage account {name!r} has allowBlobPublicAccess "
                        f"enabled. Any container in it can be set to anonymous "
                        f"read, exposing its blobs to the internet.\n\n"
                        f"Disable public blob access on the account unless a "
                        f"container is deliberately public."
                    ),
                    raw_data={"storage_account": name},
                    asset_path=f"Azure\\Storage\\{name}",
                    confidence_score=1.0,
                    tags=["cloud", "azure", "storage", "public_access"],
                )
            )

        # Insecure transport. Without this, the account accepts plain HTTP.
        if getattr(account, "enable_https_traffic_only", None) is False:
            findings.append(
                AgentFinding(
                    finding_type="cloud_configuration",
                    severity="medium",
                    title=f"Azure storage account {name!r} permits plain HTTP",
                    description=(
                        f"Storage account {name!r} does not enforce HTTPS-only "
                        f"traffic, so data can be read and written over "
                        f"unencrypted HTTP.\n\nEnable 'secure transfer required'."
                    ),
                    raw_data={"storage_account": name},
                    asset_path=f"Azure\\Storage\\{name}",
                    confidence_score=1.0,
                    tags=["cloud", "azure", "storage", "encryption"],
                )
            )

    return findings


def _check_security_center(credential: Any, subscription_id: str) -> list[AgentFinding]:
    from azure.mgmt.security import SecurityCenter

    client = SecurityCenter(credential, subscription_id)
    findings: list[AgentFinding] = []

    # Defender for Cloud pricing tier per resource type. 'Free' means the
    # advanced threat protection for that resource is off.
    free_tiers = []
    for pricing in client.pricings.list().value or []:
        if getattr(pricing, "pricing_tier", None) == "Free":
            free_tiers.append(getattr(pricing, "name", "unknown"))

    if free_tiers:
        findings.append(
            AgentFinding(
                finding_type="cloud_configuration",
                severity="medium",
                title=f"Defender for Cloud is off for {len(free_tiers)} resource type(s)",
                description=(
                    "Microsoft Defender for Cloud is on the Free tier — meaning "
                    "its threat protection is disabled — for: "
                    + ", ".join(sorted(free_tiers))
                    + ".\n\nEnable the Standard tier for the resource types that "
                    "matter to your workload."
                ),
                raw_data={"free_tier_resources": sorted(free_tiers)},
                asset_path="Azure\\Defender",
                confidence_score=1.0,
                tags=["cloud", "azure", "defender", "threat_protection"],
            )
        )

    return findings
