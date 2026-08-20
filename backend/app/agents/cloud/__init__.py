"""Cloud security posture: read-only AWS and Azure checks.

Never fabricates a result — an unconfigured provider is reported as
NOT_CONFIGURED, not as a clean scan. Cloud API paths are NOT VERIFIED without
live credentials.
"""
from app.agents.cloud.agent import CloudSecurityAgent
from app.agents.cloud.detect import (
    ProviderStatus,
    all_statuses,
    aws_status,
    azure_status,
)

__all__ = [
    "CloudSecurityAgent",
    "ProviderStatus",
    "all_statuses",
    "aws_status",
    "azure_status",
]
