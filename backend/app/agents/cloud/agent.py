from __future__ import annotations

import logging
from typing import Any, AsyncIterator

from app.agents.cloud.detect import ProviderStatus, aws_status, azure_status
from app.core.base_agent import AgentFinding, AgentTask, BaseAgent

logger = logging.getLogger(__name__)


class CloudSecurityAgent(BaseAgent):
    """
    Read-only posture checks for AWS and Azure.

    The governing rule is stated everywhere it could be forgotten: **this agent
    never fabricates a cloud result.** A provider with no SDK or no credentials
    produces a NOT_CONFIGURED finding that says exactly what to configure — not
    an empty scan that reads as "cloud is clean". Inventing "all buckets
    private" for an account nobody queried is the single most dangerous thing a
    cloud security tool can do, because it manufactures assurance.

    When a provider *is* configured, its checks run read-only (list / get /
    describe only — nothing is created, changed, or deleted) and any that fail
    on a permission or an expired token become an error finding, still never a
    fabricated pass.

    Cloud API paths are **NOT VERIFIED** in this build: no cloud credentials are
    available in the development environment, so the boto3 and Azure code has
    been written to the documented shapes and structurally tested with stubs,
    but has not run against a live account. The detection, NOT_CONFIGURED, and
    no-fabrication behaviour *is* verified.
    """

    agent_type = "cloud_security"
    version = "1.0.0"
    capabilities = [
        "aws_posture",
        "azure_posture",
        "credential_detection",
        "read_only",
    ]

    async def execute(self, task: AgentTask) -> AsyncIterator[AgentFinding]:
        # Which providers to consider. Default both; a caller may narrow it.
        requested = task.payload.get("providers")
        want = set(requested) if isinstance(requested, list) else {"aws", "azure"}

        statuses: list[tuple[ProviderStatus, Any]] = []
        if "aws" in want:
            statuses.append((aws_status(), _run_aws))
        if "azure" in want:
            statuses.append((azure_status(), _run_azure))

        for status, runner in statuses:
            if not status.ready:
                yield _not_configured(status)
                continue
            try:
                for finding in runner():
                    yield finding
            except Exception as exc:
                # The whole provider scan failed after readiness passed —
                # credentials that resolved locally but were rejected, or a
                # transport error. Reported, never hidden as a clean result.
                logger.error(
                    "Cloud scan for %s failed after readiness check: %s",
                    status.provider,
                    exc,
                    exc_info=True,
                )
                yield AgentFinding(
                    finding_type="cloud_configuration",
                    severity="informational",
                    title=f"{status.provider.upper()} scan could not complete",
                    description=(
                        f"Credentials resolved but the scan failed: {exc}\n\n"
                        "No conclusion can be drawn about this provider from this "
                        "run. This is not a clean result — it is an unfinished "
                        "one."
                    ),
                    raw_data={"provider": status.provider, "error": str(exc)[:300]},
                    asset_path=f"{status.provider.upper()}\\scan",
                    confidence_score=1.0,
                    tags=["cloud", status.provider, "coverage_gap"],
                )

    async def health_check(self) -> dict[str, Any]:
        aws = aws_status()
        azure = azure_status()
        return {
            "healthy": True,
            "reads_host": False,
            "providers": {"aws": aws.to_dict(), "azure": azure.to_dict()},
            # Stated in the health check because "cloud_security: healthy" is
            # exactly where an operator would assume the cloud is being scanned.
            # Healthy here means the agent is ready to scan whatever is
            # configured — it does not mean any provider is configured.
            "scope": (
                "scans only providers with an SDK and credentials present; an "
                "unconfigured provider is reported as NOT_CONFIGURED, never as "
                "clean. Cloud API paths are NOT VERIFIED without live credentials."
            ),
        }


def _run_aws() -> list[AgentFinding]:
    from app.agents.cloud.aws import scan_aws

    return scan_aws()


def _run_azure() -> list[AgentFinding]:
    from app.agents.cloud.azure_scanner import scan_azure

    return scan_azure()


def _not_configured(status: ProviderStatus) -> AgentFinding:
    """
    The honest answer for a provider that cannot be scanned.

    Informational, not a failure: a deployment that does not use AWS is not
    misconfigured for lacking AWS credentials. The finding says what would be
    needed, so an operator who *does* use that cloud knows exactly what to set.
    """
    return AgentFinding(
        finding_type="cloud_configuration",
        severity="informational",
        title=f"{status.provider.upper()} cloud scanning is not configured",
        description=(
            f"{status.reason}\n\n"
            f"No {status.provider.upper()} resources were assessed in this scan. "
            f"This is a statement about configuration, not about your cloud "
            f"security — nothing was checked, so nothing can be concluded.\n\n"
            f"Once configured, this agent checks (read-only): "
            + _preview(status.provider)
        ),
        raw_data=status.to_dict(),
        asset_path=f"{status.provider.upper()}\\not_configured",
        confidence_score=1.0,
        tags=["cloud", status.provider, "not_configured"],
    )


def _preview(provider: str) -> str:
    if provider == "aws":
        return (
            "root MFA, IAM access-key age, S3 public access and encryption, "
            "security groups open to the internet, and CloudTrail coverage."
        )
    return (
        "storage-account public access and HTTPS enforcement, and Defender for "
        "Cloud coverage."
    )
