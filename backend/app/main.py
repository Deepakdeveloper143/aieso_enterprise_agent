from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.agents.cloud import CloudSecurityAgent
from app.agents.compliance import ComplianceAgent
from app.agents.github import GitHubAgent
from app.agents.incident import IncidentResponseAgent
from app.agents.iam import IAMAgent
from app.agents.network import NetworkAgent
from app.agents.notification import NotificationAgent
from app.agents.notification.service import NotificationError
from app.agents.quantum import QuantumAgent
from app.agents.rag import KnowledgeAgent
from app.agents.reporting import ReportingAgent
from app.agents.security import SecurityAgent
from app.agents.threat_intel import ThreatIntelligenceAgent
from app.agents.vulnerability import VulnerabilityAgent
from app.agents.vault import SecureVaultAgent
from app.agents.verification import VerificationAgent
from app.agents.vault.keys import VaultError, VaultSealError
from app.api.v1.router import api_router
from app.background import BackgroundMaintenance
from app.config import get_settings
from app.core.security import validate_secret_key
from app.core.supervisor import get_supervisor
from app.database import (
    describe_connection_failure,
    dispose_engine,
    get_session_factory,
    is_connection_failure,
    verify_schema_is_current,
)
from app.edge.middleware import EdgeGuardMiddleware, SecurityHeadersMiddleware
from app.edge.policy import get_edge_policy
from app.edge.rate_limit import get_rate_limiter
from app.exceptions import (
    AIESOBaseError,
    AuthError,
    BudgetExceededError,
    CostError,
    DatabaseUnavailableError,
    EvaluationError,
    MemoryError_,
    PromptPurifyError,
    WorkflowError,
)
from app.management.enrollment import DeviceAuthError, EnrollmentError
from app.management.fleet import FleetError
from app.management.operations import OperationError
from app.management.task_queue import TaskQueueError
from app.middleware.audit import AuditMiddleware
from app.monitoring.hub import get_monitoring_hub
from app.monitoring.publisher import get_event_bridge
from app.observability.logging import configure_logging
from app.observability.middleware import ObservabilityMiddleware
from app.orchestration import runner as investigation_runner
from app.orchestration.engine import InvestigationEngine, InvestigationError
from app.orchestration import PlanError

settings = get_settings()

# Configures structlog and the stdlib root logger together, so a
# `logging.info` in an agent and a `structlog.info` in the audit engine
# produce the same JSON shape — and so every record carries the correlation
# identifiers and passes through credential redaction.
configure_logging(level=settings.audit_log_level, json_output=settings.log_json)

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("AI-ESO %s starting up...", settings.app_version)

    # Fail fast on a placeholder signing key: with one, anyone can mint a token
    # for any role in any organization, so starting up would be worse than not.
    validate_secret_key(settings.secret_key, debug=settings.debug)

    # Migrations are the only way the schema is built. Verified rather than
    # applied, because applying them automatically means an unreviewed schema
    # change can ship with a routine restart. Strict outside debug so a stale
    # deployment fails at boot instead of at the first query that needs a
    # column the database does not have.
    await verify_schema_is_current(strict=not settings.debug)

    # Resolved during startup rather than on the first request. Both parse
    # configuration and can raise on a malformed CIDR or Redis URL, and that
    # belongs at boot where it stops the process, not mid-request where it
    # becomes a 500 for one unlucky caller.
    policy = get_edge_policy()
    limiter = get_rate_limiter()
    logger.info(
        "Edge security %s (rate limiting via %s).",
        "enabled" if policy.enabled else "DISABLED",
        type(limiter.backend).__name__,
    )

    supervisor = get_supervisor()
    await supervisor.start()
    supervisor.register_agent(SecurityAgent())
    supervisor.register_agent(NetworkAgent())
    supervisor.register_agent(QuantumAgent())
    supervisor.register_agent(GitHubAgent())
    # Identity posture on the endpoint: who can act on this host, and what
    # it would take for someone else to become them. Local scope only —
    # domain identity is governed in Active Directory, not from here.
    supervisor.register_agent(IAMAgent())
    # Patch exposure. End-of-support software and update latency are
    # conclusive without a CVE feed; the agent states that limit in its own
    # output rather than letting a quiet result read as a clean bill.
    supervisor.register_agent(VulnerabilityAgent())
    # Reconstructs incidents from records the platform already holds. It
    # detects nothing new — it answers the questions that only exist across
    # findings: what was one event, was it contained, and did it come back.
    supervisor.register_agent(IncidentResponseAgent())
    # Cloud posture. Reads only providers that are actually configured;
    # an unconfigured provider is reported as NOT_CONFIGURED, never as a
    # clean scan. Cloud API paths are NOT VERIFIED without live credentials.
    supervisor.register_agent(CloudSecurityAgent())
    # The four analysis agents. None of them reads the host: compliance
    # evaluates collected state, and the other three reason over findings,
    # documents, and recorded history that other agents produced.
    supervisor.register_agent(ComplianceAgent())
    supervisor.register_agent(ThreatIntelligenceAgent())
    supervisor.register_agent(KnowledgeAgent())
    supervisor.register_agent(ReportingAgent())
    # Platform-service agents. Each audits the subsystem it names rather
    # than performing its work: sending, storing, and verifying happen on
    # the request path, while these report on what nobody checks.
    supervisor.register_agent(NotificationAgent())
    supervisor.register_agent(SecureVaultAgent())
    # The quality gate other agents must pass, so they do not blindly
    # trust each other. It reads no host and makes no new claim — it
    # validates findings other agents produced. Last node in an A2A chain.
    supervisor.register_agent(VerificationAgent())
    logger.info("Supervisor started.")

    # Republishes internal agent events onto the live monitoring stream.
    # Started before traffic is served so a console connecting immediately
    # after a restart does not miss the first minute of activity.
    if settings.monitoring_enabled:
        await get_event_bridge().start()

    # Drains the cost meter into the ledger, expires stale session memory, and
    # sweeps the fleet for silent devices and abandoned tasks. None of these
    # has a request responsible for it: an LLM call made by an agent has no
    # session to write through, and a device that went offline cannot report
    # that it did.
    # Threat feeds, if the operator supplied any. Loaded once at startup
    # rather than polled: a feed file changes when someone puts a new one
    # there, and the reload endpoint covers that without spending I/O on the
    # common case of nothing having changed.
    if settings.threat_feed_directory:
        try:
            from app.agents.threat_intel import get_threat_intelligence

            outcome = get_threat_intelligence().load_feeds()
            logger.info(
                "Threat feeds loaded: %s vulnerabilit(ies), %s indicator(s), "
                "%s file(s) skipped.",
                outcome.get("vulnerabilities_loaded", 0),
                outcome.get("indicators_loaded", 0),
                len(outcome.get("skipped", [])),
            )
        except Exception as exc:
            # Enrichment is additive. A bad feed directory must not stop the
            # platform from detecting, scanning, or remediating.
            logger.error("Threat feed loading failed: %s", exc, exc_info=True)

    maintenance = BackgroundMaintenance()
    await maintenance.start()

    # An investigation left mid-flight by a restart is not running anywhere:
    # the process that owned its scheduler is gone. Left alone the row sits
    # in INVESTIGATING forever, which every dashboard reads as work in
    # progress — and is why nobody notices the restart happened.
    try:
        async with get_session_factory()() as session:
            recovered = await InvestigationEngine(session).recover_orphaned()
        if recovered:
            logger.warning(
                "Marked %d investigation(s) failed after an unclean shutdown.",
                recovered,
            )
    except Exception as exc:
        # Recovery is housekeeping. A database that cannot answer this yet
        # must not stop the application from serving everything else.
        logger.error("Investigation recovery skipped: %s", exc)

    # Re-apply any persisted AI runtime settings so a model/temperature change
    # made through the Settings Center survives a restart. The live client is
    # built from environment defaults above; this overlays the stored overrides.
    # The API key is never touched here — it stays owned by the environment.
    try:
        from app.core.llm import get_llm_client
        from app.services.settings_service import (
            effective_ai_config,
            read_stored_groq_api_key,
        )

        async with get_session_factory()() as session:
            effective = await effective_ai_config(session)
            stored_key = await read_stored_groq_api_key(session)
        get_llm_client().reload(
            model=effective.get("groq_model"),
            temperature=effective.get("groq_temperature"),
            max_tokens=effective.get("groq_max_tokens"),
            # None keeps the environment key the client was built with.
            api_key=stored_key,
        )
    except Exception as exc:
        # A settings overlay that cannot be read must not stop startup: the
        # client keeps the environment defaults it was built with.
        logger.error("Runtime AI settings overlay skipped: %s", exc)

    yield

    logger.info("AI-ESO shutting down...")
    # Detached before the hub closes. The event bus is a process-wide
    # singleton that holds handler references indefinitely, so a bridge left
    # subscribed across a restarted lifespan would forward every event twice —
    # which reads to an analyst as the alert genuinely firing again.
    if settings.monitoring_enabled:
        await get_event_bridge().stop()
    # Dropped before the event loop closes so every console is told the
    # stream ended, rather than being left holding a socket that has
    # silently stopped delivering.
    await get_monitoring_hub().close()
    # Cancelled rather than awaited: an agent scan can take ten minutes, and
    # a deploy that waits for one looks hung. The rows are recovered on the
    # next startup, which is honest about what happened to them.
    await investigation_runner.shutdown()
    await maintenance.stop()
    await supervisor.stop()
    await dispose_engine()
    logger.info("Shutdown complete.")


app = FastAPI(
    title="AI-ESO",
    description=(
        "Artificial Intelligence Enterprise Security Operating System — "
        "multi-agent security platform for endpoint, network, cloud, "
        "quantum, and AI security operations."
    ),
    version=settings.app_version,
    docs_url="/docs" if settings.debug else None,
    redoc_url="/redoc" if settings.debug else None,
    lifespan=lifespan,
)

# -----------------------------------------------------------------------
# Middleware
# -----------------------------------------------------------------------

# Starlette applies middleware in reverse registration order, so the LAST one
# added is the outermost. The intended request path is:
#
#   ObservabilityMiddleware  — binds correlation context and records latency
#     └ SecurityHeadersMiddleware — hardens every response, including failures
#       └ EdgeGuardMiddleware — IP rules, host check, body cap, rate limiting
#         └ CORSMiddleware
#           └ AuditMiddleware
#             └ routing
#
# Observability is outermost so a request refused by the edge layer is still
# measured and still carries a correlation id — a rejected request is exactly
# the one someone needs to trace. Security headers sit outside the guard so
# they are present on its 429s and 413s too.
app.add_middleware(AuditMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(EdgeGuardMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(ObservabilityMiddleware)

# -----------------------------------------------------------------------
# Exception Handlers
# -----------------------------------------------------------------------


@app.exception_handler(PromptPurifyError)
async def prompt_purify_handler(request: Request, exc: PromptPurifyError) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(WorkflowError)
async def workflow_error_handler(request: Request, exc: WorkflowError) -> JSONResponse:
    status_map = {
        "APPROVAL_REQUIRED": 403,
        "APPROVAL_EXPIRED": 410,
        "INVALID_TRANSITION": 422,
        "WORKFLOW_NOT_FOUND": 404,
    }
    return JSONResponse(
        status_code=status_map.get(exc.code, 400),
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(AuthError)
async def auth_error_handler(request: Request, exc: AuthError) -> JSONResponse:
    status_map = {
        "UNAUTHORIZED": 401,
        "FORBIDDEN": 403,
        "INVALID_TOKEN": 401,
        # MFA states are distinguished so the client can route the user to the
        # right screen: enrol, retry, or wait out a lockout.
        "MFA_REQUIRED": 403,
        "MFA_NOT_ENROLLED": 403,
        "MFA_INVALID_CODE": 401,
        "MFA_LOCKED": 429,
        "MFA_ALREADY_ENROLLED": 409,
        "MFA_DISABLED": 501,
    }
    return JSONResponse(
        status_code=status_map.get(exc.code, 401),
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(BudgetExceededError)
async def budget_exceeded_handler(
    request: Request, exc: BudgetExceededError
) -> JSONResponse:
    """
    402 for an exhausted AI budget.

    Only the explanation layer can reach this. Detection, scanning, findings,
    approvals, and remediation never consult a budget — an exhausted spending
    cap must degrade the assistant, never the security product — so the message
    says so explicitly rather than leaving the user to wonder what stopped.
    """
    logger.warning(
        "AI budget exhausted: $%.2f of $%.2f (%s)",
        exc.spent_usd,
        exc.limit_usd,
        exc.period,
    )
    return JSONResponse(
        status_code=402,
        content={
            "error": exc.code,
            "message": exc.message,
            "spent_usd": round(exc.spent_usd, 2),
            "limit_usd": round(exc.limit_usd, 2),
            "period": exc.period,
        },
    )


@app.exception_handler(CostError)
async def cost_error_handler(request: Request, exc: CostError) -> JSONResponse:
    return JSONResponse(
        status_code=400, content={"error": exc.code, "message": exc.message}
    )


@app.exception_handler(MemoryError_)
async def memory_error_handler(request: Request, exc: MemoryError_) -> JSONResponse:
    status_map = {"SESSION_NOT_FOUND": 404}
    return JSONResponse(
        status_code=status_map.get(exc.code, 400),
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(EnrollmentError)
@app.exception_handler(FleetError)
@app.exception_handler(TaskQueueError)
@app.exception_handler(OperationError)
async def management_error_handler(request: Request, exc: AIESOBaseError) -> JSONResponse:
    """
    Map management-plane failures onto the status the client can act on.

    Without this they all collapse to 400, which tells a console nothing: "you
    are not senior enough", "that approval was never granted", and "that device
    does not exist" call for three different responses in the UI, and a single
    status makes them indistinguishable.
    """
    status_map = {
        # Authorization — the caller may not do this.
        "FORBIDDEN": 403,
        "APPROVAL_REQUIRED": 403,
        "APPROVAL_NOT_GRANTED": 403,
        # Absent — and answered as absent rather than forbidden, so the
        # response does not confirm that an id exists in another tenant.
        "DEVICE_NOT_FOUND": 404,
        "GROUP_NOT_FOUND": 404,
        "TASK_NOT_FOUND": 404,
        "TOKEN_NOT_FOUND": 404,
        "ORG_NOT_FOUND": 404,
        # Conflict — the request was well formed but the state disagrees.
        "GROUP_EXISTS": 409,
        "TASK_ALREADY_TERMINAL": 409,
        "DEVICE_LIMIT_REACHED": 409,
        "ORG_INACTIVE": 409,
        # Volume.
        "TOO_MANY_EVENTS": 413,
        "FANOUT_TOO_LARGE": 413,
    }
    status_code = status_map.get(exc.code, 400)
    if status_code >= 500 or status_code == 403:
        logger.warning("Management request refused (%s): %s", exc.code, exc.message)
    return JSONResponse(
        status_code=status_code,
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(DeviceAuthError)
async def device_auth_error_handler(
    request: Request, exc: DeviceAuthError
) -> JSONResponse:
    """
    One response for every device authentication failure.

    Unknown, revoked, expired, and malformed are deliberately indistinguishable
    — anything that can reach the device plane could otherwise probe for which
    guessed credentials once corresponded to a real endpoint.
    """
    return JSONResponse(
        status_code=401,
        content={"error": exc.code, "message": exc.message},
        headers={"WWW-Authenticate": "Bearer"},
    )


@app.exception_handler(EvaluationError)
async def evaluation_error_handler(
    request: Request, exc: EvaluationError
) -> JSONResponse:
    status_map = {
        "EVALUATION_SUITE_NOT_FOUND": 404,
        "EVALUATION_AGENT_UNKNOWN": 404,
        "EVALUATION_DISABLED": 501,
    }
    return JSONResponse(
        status_code=status_map.get(exc.code, 400),
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(VaultSealError)
async def vault_seal_error_handler(request: Request, exc: VaultSealError) -> JSONResponse:
    """
    A key the vault cannot unseal is an operator problem, not a client one.

    500, and deliberately so: nothing the caller sent caused it and no retry or
    corrected request will help. The remedy — restore the previous SECRET_KEY —
    belongs in the message because the alternative reading ("the data is
    corrupt") sends someone to restore a backup they do not need.
    """
    logger.error("Vault seal failure: %s", exc.message)
    return JSONResponse(
        status_code=500,
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(VaultError)
async def vault_error_handler(request: Request, exc: VaultError) -> JSONResponse:
    """
    Map vault failures onto statuses a console can act on.

    A denied read is 403 and a missing secret is 404. Neither reveals more than
    the caller already knew: the name was in the request, and answering "no
    such secret" to someone who may not read it discloses nothing they could
    not learn by writing one with that name.
    """
    status_map = {
        "VAULT_ACCESS_DENIED": 403,
        "VAULT_SECRET_NOT_FOUND": 404,
        "VAULT_DOCUMENT_NOT_FOUND": 404,
        "VAULT_INVALID_NAME": 422,
        "VAULT_EMPTY_VALUE": 422,
        "VAULT_EMPTY_DOCUMENT": 422,
        # The ciphertext decrypted but the plaintext is not what was stored.
        # Not the caller's fault, and the document is withheld rather than
        # returned with a warning nobody reads.
        "VAULT_INTEGRITY_FAILED": 500,
        # SECRET_KEY is unset, so the vault has no root key to derive from.
        # 500 because no request the client could send would succeed, and a 4xx
        # would send someone looking at their own payload for a deployment
        # problem.
        "VAULT_NOT_CONFIGURED": 500,
    }
    status_code = status_map.get(exc.code, 400)
    if status_code == 403:
        # Logged at warning because a refused credential read is the more
        # interesting event, not the less.
        logger.warning("Vault access refused (%s): %s", exc.code, exc.message)
    elif status_code >= 500:
        logger.error("Vault failure (%s): %s", exc.code, exc.message)
    return JSONResponse(
        status_code=status_code,
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(NotificationError)
async def notification_error_handler(
    request: Request, exc: NotificationError
) -> JSONResponse:
    status_map = {
        "CHANNEL_EXISTS": 409,
        "CHANNEL_NOT_FOUND": 404,
        "UNKNOWN_CHANNEL_TYPE": 422,
        "INVALID_SEVERITY": 422,
        # A credential pasted into channel configuration. 422 rather than 400:
        # the request is understood and the specific field is the problem.
        "CREDENTIAL_IN_CONFIG": 422,
    }
    return JSONResponse(
        status_code=status_map.get(exc.code, 400),
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(PlanError)
@app.exception_handler(InvestigationError)
async def investigation_error_handler(
    request: Request, exc: AIESOBaseError
) -> JSONResponse:
    """
    Orchestration failures, separated by what the caller has to do next.

    An unknown playbook is a 404 the caller can fix; a deployment with no
    matching agent is a 501 nobody can fix from the client side. Collapsing
    them would leave a console unable to tell "you asked for the wrong thing"
    from "this server cannot do that".
    """
    status_map = {
        "INVESTIGATION_NOT_FOUND": 404,
        "PLAN_UNKNOWN_TYPE": 404,
        "INVESTIGATION_TERMINAL": 409,
        "INVESTIGATION_INVALID_TRANSITION": 409,
        "PLAN_AGENT_UNAVAILABLE": 501,
        "PLAN_TOO_LARGE": 413,
    }
    return JSONResponse(
        status_code=status_map.get(exc.code, 400),
        content={"error": exc.code, "message": exc.message},
    )


@app.exception_handler(AIESOBaseError)
async def aies_o_error_handler(request: Request, exc: AIESOBaseError) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={"error": exc.code, "message": exc.message},
    )


def _service_unavailable(exc: Exception) -> JSONResponse:
    # One line, not a traceback. An unreachable database says nothing about
    # where in the code it was noticed, and the full driver stack repeated for
    # every in-flight request buries everything else in the log.
    logger.error("Database unavailable — %s", describe_connection_failure(exc))
    unavailable = DatabaseUnavailableError()
    return JSONResponse(
        status_code=503,
        content={"error": unavailable.code, "message": unavailable.message},
        headers={"Retry-After": "5"},
    )


@app.exception_handler(DatabaseUnavailableError)
async def database_unavailable_handler(
    request: Request, exc: DatabaseUnavailableError
) -> JSONResponse:
    return _service_unavailable(exc)


@app.exception_handler(SQLAlchemyError)
async def sqlalchemy_error_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    """
    Connectivity failures become 503; everything else stays a 500.

    Registering the handler on SQLAlchemyError rather than Exception matters:
    Starlette re-raises from the catch-all handler so the server can log it,
    which is what produced a full traceback per failed request.
    """
    if is_connection_failure(exc):
        return _service_unavailable(exc)
    logger.error("Database error: %s", exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "INTERNAL_ERROR", "message": "An unexpected error occurred."},
    )


@app.exception_handler(OSError)
async def os_error_handler(request: Request, exc: OSError) -> JSONResponse:
    """
    A socket error can reach the handler unwrapped.

    SQLAlchemy only translates driver exceptions, and a DNS failure during
    connect happens before the driver is involved — so socket.gaierror arrives
    here as itself.
    """
    if is_connection_failure(exc):
        return _service_unavailable(exc)
    logger.error("Unhandled OS error: %s", exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "INTERNAL_ERROR", "message": "An unexpected error occurred."},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error("Unhandled exception: %s", exc, exc_info=True)
    return JSONResponse(
        status_code=500,
        content={"error": "INTERNAL_ERROR", "message": "An unexpected error occurred."},
    )


# -----------------------------------------------------------------------
# Routes
# -----------------------------------------------------------------------

app.include_router(api_router, prefix=settings.api_v1_prefix)


@app.get("/", include_in_schema=False)
async def root() -> dict[str, Any]:
    return {
        "name": settings.app_name,
        "version": settings.app_version,
        "status": "operational",
        "docs": "/docs" if settings.debug else "disabled in production",
    }
