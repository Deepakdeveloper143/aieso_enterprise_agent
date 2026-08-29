from fastapi import APIRouter

from app.api.v1.endpoints.agent_gateway import router as agent_gateway_router
from app.api.v1.endpoints.a2a import router as a2a_router
from app.api.v1.endpoints.agents import router as agents_router
from app.api.v1.endpoints.approvals import router as approvals_router
from app.api.v1.endpoints.assistant import router as assistant_router
from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.cloud import router as cloud_router
from app.api.v1.endpoints.cost import router as cost_router
from app.api.v1.endpoints.dashboard import router as dashboard_router
from app.api.v1.endpoints.evaluation import router as evaluation_router
from app.api.v1.endpoints.findings import router as findings_router
from app.api.v1.endpoints.health import router as health_router
from app.api.v1.endpoints.incidents import router as incidents_router
from app.api.v1.endpoints.investigations import router as investigations_router
from app.api.v1.endpoints.knowledge import router as knowledge_router
from app.api.v1.endpoints.management import router as management_router
from app.api.v1.endpoints.memory import router as memory_router
from app.api.v1.endpoints.mfa import router as mfa_router
from app.api.v1.endpoints.monitoring import router as monitoring_router
from app.api.v1.endpoints.notifications import router as notifications_router
from app.api.v1.endpoints.observability import router as observability_router
from app.api.v1.endpoints.reports import router as reports_router
from app.api.v1.endpoints.scans import router as scans_router
from app.api.v1.endpoints.secure_share import router as secure_share_router
from app.api.v1.endpoints.security import router as security_router
from app.api.v1.endpoints.security_graph import router as security_graph_router
from app.api.v1.endpoints.settings import router as settings_router
from app.api.v1.endpoints.threat_intel import router as threat_intel_router
from app.api.v1.endpoints.users import router as users_router
from app.api.v1.endpoints.vault import router as vault_router
from app.api.v1.endpoints.workflows import router as workflows_router

api_router = APIRouter()

api_router.include_router(health_router)
api_router.include_router(auth_router)
# Registered after the auth router so the more specific /auth/mfa/* paths do
# not shadow, or get shadowed by, anything the auth router defines under
# /auth.
api_router.include_router(mfa_router)
api_router.include_router(users_router)
api_router.include_router(agents_router)
# A2A protocol layer: agent discovery, cards, and agent-to-agent tasks
# over the same Supervisor and RBAC the dispatch API uses.
api_router.include_router(a2a_router)
api_router.include_router(scans_router)
api_router.include_router(dashboard_router)
api_router.include_router(findings_router)
api_router.include_router(cloud_router)
api_router.include_router(approvals_router)
api_router.include_router(workflows_router)
# Multi-agent orchestration. Registered before the assistant because the
# assistant creates investigations through it rather than dispatching
# agents itself.
api_router.include_router(investigations_router)
# Reads the findings the investigation layer produced, so it is registered
# after it.
api_router.include_router(incidents_router)
api_router.include_router(assistant_router)
api_router.include_router(memory_router)

# The analysis agents' request/response surfaces. Knowledge retrieval and
# report generation are served directly rather than dispatched: a caller
# who asked for a passage or a document wants it, not a job id to poll.
api_router.include_router(knowledge_router)
api_router.include_router(reports_router)

# Management plane: the manager-facing console, the device-facing gateway,
# and the live stream both of them feed.
api_router.include_router(management_router)
api_router.include_router(agent_gateway_router)
api_router.include_router(monitoring_router)

# Platform-operations routers: what the system is doing, costing, and whether
# its detectors still work.
api_router.include_router(observability_router)
api_router.include_router(cost_router)
api_router.include_router(evaluation_router)

# Platform-service routers: credentials and alerting. The vault router is
# registered first because the notification surface references secrets by name.
api_router.include_router(vault_router)
api_router.include_router(notifications_router)

# The Settings Center's secure control plane: read-only surfacing of real
# configuration and health, plus an allowlisted, audited runtime-settings
# write path. Registered last — it reads across every subsystem above.
api_router.include_router(settings_router)

# Quantum-Safe Secure Share: upload → encrypt (ML-KEM-768 + HKDF + AES-256-GCM,
# reusing the quantum layer) → share → authorized redeem → integrity-verified
# decrypt → download. Keys stay in the vault; the share code is not the key.
api_router.include_router(secure_share_router)

# Malware-scanner health and the EICAR self-test for Secure Share.
api_router.include_router(security_router)

# Threat-intelligence feed status, test-connection, and sync (honest baseline /
# external state — never a silent fallback).
api_router.include_router(threat_intel_router)

# Security Graph + Attack Path (real relationships only).
api_router.include_router(security_graph_router)
