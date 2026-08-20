from __future__ import annotations

import logging
import os
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------------
# Cloud provider readiness.
#
# The one rule that governs this whole agent: **never fabricate a cloud
# result.** A security tool that invents "S3 buckets: all private" for an
# account it never actually queried is worse than one that says nothing — it
# manufactures false assurance about infrastructure nobody looked at.
#
# So readiness is a precondition, checked here with local, network-free calls,
# and reported honestly. An unconfigured provider produces a NOT_CONFIGURED
# finding with setup instructions, not an empty clean bill.
# ----------------------------------------------------------------------

# Azure service-principal variables. All four must be present for the agent to
# authenticate non-interactively; a partial set is a misconfiguration, not a
# usable credential.
_AZURE_SP_VARS = (
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_SUBSCRIPTION_ID",
)


@dataclass(frozen=True)
class ProviderStatus:
    """Whether one cloud provider can be scanned, and why not if it cannot."""

    provider: str
    sdk_installed: bool
    credentials_present: bool
    reason: str

    @property
    def ready(self) -> bool:
        return self.sdk_installed and self.credentials_present

    def to_dict(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "sdk_installed": self.sdk_installed,
            "credentials_present": self.credentials_present,
            "ready": self.ready,
            "reason": self.reason,
        }


def _aws_credentials_present() -> bool:
    """
    Whether boto3 can resolve credentials — locally, without a network call.

    `get_credentials()` walks the standard chain (env vars, shared config,
    profile, instance role) and returns None when nothing resolves. It does not
    validate them against AWS, so this is fast and side-effect free; whether the
    credentials actually work is discovered when the first real call is made and
    is reported as a scan error, not fabricated as a pass.
    """
    try:
        import boto3  # noqa: PLC0415 — deliberately lazy; boto3 is optional

        return boto3.Session().get_credentials() is not None
    except Exception as exc:  # pragma: no cover — defensive; any failure = not present
        logger.debug("AWS credential probe failed: %s", exc)
        return False


def aws_status() -> ProviderStatus:
    try:
        import boto3  # noqa: F401, PLC0415
    except ImportError:
        return ProviderStatus(
            "aws",
            sdk_installed=False,
            credentials_present=False,
            reason=(
                "boto3 is not installed. Install it to enable AWS scanning: "
                "pip install boto3"
            ),
        )

    if not _aws_credentials_present():
        return ProviderStatus(
            "aws",
            sdk_installed=True,
            credentials_present=False,
            reason=(
                "No AWS credentials resolved. Provide them the standard way — "
                "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, an AWS_PROFILE, or "
                "an attached instance role. Read-only access is sufficient."
            ),
        )

    return ProviderStatus("aws", sdk_installed=True, credentials_present=True, reason="ready")


def azure_status() -> ProviderStatus:
    try:
        import azure.identity  # noqa: F401, PLC0415
        import azure.mgmt.storage  # noqa: F401, PLC0415
    except ImportError:
        return ProviderStatus(
            "azure",
            sdk_installed=False,
            credentials_present=False,
            reason=(
                "The Azure SDK is not installed. Install it to enable Azure "
                "scanning: pip install azure-identity azure-mgmt-storage "
                "azure-mgmt-security azure-mgmt-network"
            ),
        )

    missing = [var for var in _AZURE_SP_VARS if not os.environ.get(var)]
    if missing:
        return ProviderStatus(
            "azure",
            sdk_installed=True,
            credentials_present=False,
            reason=(
                "No Azure credentials configured. Set a service principal: "
                + ", ".join(_AZURE_SP_VARS)
                + ". Read-only (Reader + Security Reader) is sufficient."
            ),
        )

    return ProviderStatus("azure", sdk_installed=True, credentials_present=True, reason="ready")


def all_statuses() -> list[ProviderStatus]:
    return [aws_status(), azure_status()]
