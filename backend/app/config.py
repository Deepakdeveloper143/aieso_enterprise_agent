from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BACKEND_DIR = Path(__file__).resolve().parent.parent
_PROJECT_ROOT = _BACKEND_DIR.parent


def _split_csv(raw: str) -> list[str]:
    """
    Parse a delimited setting into a list.

    Accepts either a comma-separated string or a JSON array, for the same
    reason `allowed_origins` does: values reach these settings from `.env`
    files, Docker `-e` flags, and Kubernetes manifests, and each convention
    encourages a different shape. Rejecting one of them produces a startup
    failure whose message points at the parser rather than at the value.
    """
    text = (raw or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(item).strip() for item in parsed if str(item).strip()]
        except json.JSONDecodeError:
            pass
    return [item.strip() for item in text.split(",") if item.strip()]


class Settings(BaseSettings):
    # Resolved from this file's location rather than the working directory.
    # A relative ".env" is looked up against the CWD, so running uvicorn from
    # backend/ silently loaded no configuration at all — every value fell back
    # to its default, including the placeholder secret key. Later files win, so
    # a backend/.env can override the project-root one.
    model_config = SettingsConfigDict(
        env_file=(_PROJECT_ROOT / ".env", _BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = "AI-ESO"
    app_version: str = "1.0.0"
    debug: bool = False
    secret_key: str = "change-me"
    api_v1_prefix: str = "/api/v1"
    # Held as a raw string, not list[str]. pydantic-settings JSON-decodes
    # complex field types straight from the env file, and that happens *before*
    # any validator runs — so a comma-separated ALLOWED_ORIGINS raised a
    # SettingsError instead of reaching the parser written for it. Exposed as a
    # list through the property below.
    allowed_origins_raw: str = Field(
        default="http://localhost:3000,http://localhost:5173,http://localhost:5175,http://127.0.0.1:5173,http://127.0.0.1:5175",
        validation_alias="ALLOWED_ORIGINS",
    )

    # Database (Supabase PostgreSQL)
    supabase_url: str = ""
    supabase_key: str = ""
    supabase_service_key: str = ""
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/aie_so"
    # pool_size + max_overflow is the ceiling on concurrent server connections.
    # Behind a connection pooler that ceiling is not ours to pick: Supabase's
    # Supavisor allows 15 concurrent client sessions per tenant by default, and
    # asking for more does not queue — the pooler rejects the excess outright,
    # which surfaced as connections dropped mid-statement. 8+4 stays under that
    # limit and leaves room for migrations or a script running alongside the
    # server. Raise these only after confirming the pooler's own limit.
    database_pool_size: int = 8
    database_max_overflow: int = 4
    # Bounds a single connection attempt. Without it a host that resolves but
    # never answers ties up the request until the client gives up — this is
    # what turned an unreachable database into 40-second requests.
    database_connect_timeout_seconds: int = 10
    # How long a request waits for a free pooled connection before failing.
    database_pool_timeout_seconds: int = 30

    # Groq LLM
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    groq_max_tokens: int = 4096
    groq_temperature: float = 0.1

    # Auth / JWT
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    refresh_token_expire_days: int = 7

    # Redis
    redis_url: Optional[str] = None

    # Supervisor Agent
    supervisor_max_parallel_agents: int = 10
    supervisor_task_timeout_seconds: int = 300
    supervisor_health_check_interval: int = 30

    # PromptPurify
    prompt_purify_enabled: bool = True
    prompt_purify_block_on_injection: bool = True
    prompt_purify_max_tokens: int = 8192
    prompt_purify_use_llm_verification: bool = True

    # Workflow Engine
    workflow_auto_remediate: bool = False
    workflow_approval_timeout_hours: int = 24
    # Findings below this severity are recorded but do not open an approval
    # request, so routine low-severity hygiene does not bury real decisions.
    workflow_min_severity: str = "medium"
    # Second gate on the approval queue. Risk score folds in detection
    # confidence, so it filters low-confidence findings that severity alone
    # would admit. 15 is the floor of the "low" risk band.
    workflow_min_risk_score: float = 15.0

    # Audit
    audit_retention_days: int = 365
    audit_log_level: str = "INFO"

    # WebSocket
    ws_heartbeat_interval: int = 30

    # ------------------------------------------------------------------
    # Malware scanning (ClamAV) for Secure Share uploads
    # ------------------------------------------------------------------
    # Disabled by default so a deployment without a clamd daemon does not block
    # every upload. When enabled, scanning is **fail-closed**: a daemon that is
    # unreachable or times out blocks the upload rather than passing it. These
    # are internal connection settings and are never exposed to unprivileged
    # frontend users.
    clamav_enabled: bool = False
    clamav_host: str = "clamav"
    clamav_port: int = 3310
    clamav_timeout_seconds: int = 30

    # ------------------------------------------------------------------
    # Firebase Cloud Messaging (browser/desktop push) — WEB config only
    # ------------------------------------------------------------------
    # These are the *publishable* Firebase web-app values. Firebase itself ships
    # them in every client bundle, so they are not secrets and are served to the
    # browser through an authenticated endpoint. The FCM *server key* that
    # authorises sending is categorically different: it never appears here — it
    # lives in the vault and is referenced by a push notification channel. Push
    # reads as NOT CONFIGURED until these are set.
    fcm_project_id: str = ""
    fcm_web_api_key: str = ""
    fcm_sender_id: str = ""
    fcm_app_id: str = ""
    fcm_vapid_key: str = ""

    # ------------------------------------------------------------------
    # Edge security layer
    # ------------------------------------------------------------------
    edge_security_enabled: bool = True
    # 0 keeps the tier's built-in default. Only the three tiers an operator
    # realistically tunes are exposed; the rest are derived from the cost of
    # the work they gate and are not usefully adjusted without also changing
    # the work itself.
    edge_rate_limit_read_per_minute: int = 0
    edge_rate_limit_mutation_per_minute: int = 0
    edge_rate_limit_auth_per_minute: int = 0
    # Ceiling on distinct rate-limit buckets held in process. The key space
    # includes client addresses, whose cardinality is attacker-controlled.
    edge_rate_limit_max_tracked_keys: int = 100_000
    edge_max_body_bytes: int = 10 * 1024 * 1024
    edge_max_upload_bytes: int = 100 * 1024 * 1024
    edge_enable_hsts: bool = True
    edge_ip_allowlist_raw: str = Field(default="", validation_alias="EDGE_IP_ALLOWLIST")
    edge_ip_denylist_raw: str = Field(default="", validation_alias="EDGE_IP_DENYLIST")
    edge_trusted_hosts_raw: str = Field(default="", validation_alias="EDGE_TRUSTED_HOSTS")

    # ------------------------------------------------------------------
    # Observability layer
    # ------------------------------------------------------------------
    observability_enabled: bool = True
    metrics_enabled: bool = True
    # Metrics name internal routes, agent types, and error rates — a usable map
    # of the deployment for anyone probing it. Authenticated by default; open
    # it only to a scraper that is already inside the trust boundary.
    metrics_require_auth: bool = True
    log_json: bool = True

    # ------------------------------------------------------------------
    # Cost tracking layer
    # ------------------------------------------------------------------
    cost_tracking_enabled: bool = True
    # 0 means unmetered. A budget is per organization per calendar month.
    cost_default_monthly_budget_usd: float = 0.0
    # When false a breach is recorded and alerted on but not refused. Default
    # false because silently disabling the security assistant mid-incident is a
    # worse failure than an unexpected invoice.
    cost_budget_enforcement: bool = False
    cost_alert_threshold_ratio: float = 0.8
    cost_retention_days: int = 400

    # ------------------------------------------------------------------
    # Session memory store
    # ------------------------------------------------------------------
    memory_enabled: bool = True
    # The working-context budget handed to the model, in tokens. Well under the
    # model's window: retrieved findings and the system prompt also occupy it.
    memory_max_context_tokens: int = 6_000
    memory_recent_turns: int = 12
    memory_summarize_after_turns: int = 20
    memory_retention_days: int = 90
    memory_max_facts_per_session: int = 50

    # ------------------------------------------------------------------
    # Agent evaluation suite
    # ------------------------------------------------------------------
    evaluation_enabled: bool = True
    evaluation_timeout_seconds: int = 600
    # A suite scoring below this is reported as a regression.
    evaluation_min_passing_score: float = 0.80

    # ------------------------------------------------------------------
    # Management plane and live monitoring
    # ------------------------------------------------------------------
    # Turns off endpoint enrolment, the task queue, and the fleet sweeps. A
    # standalone single-device install has no fleet to manage, and leaving the
    # device-plane routes reachable there is surface for nothing.
    management_enabled: bool = True
    # How often an enrolled endpoint reports health. Devices are marked offline
    # after three missed intervals — one missed beat is a dropped packet or a
    # closing lid, and alerting on that trains people to ignore the alert.
    management_heartbeat_interval_seconds: int = 60
    management_heartbeat_retention_days: int = 30
    management_event_retention_days: int = 90
    # A single dispatch may not exceed this many endpoints. A fat-fingered
    # fleet-wide deep scan is a self-inflicted denial of service.
    management_max_dispatch_fanout: int = 5_000
    monitoring_enabled: bool = True
    # Hard ceiling on a live stream connection. Long-lived sockets outlive the
    # authorization that opened them; reconnecting re-runs the full check.
    monitoring_max_connection_seconds: int = 3_600

    # ------------------------------------------------------------------
    # Multi-factor authentication
    # ------------------------------------------------------------------
    mfa_enabled: bool = True
    mfa_issuer: str = "AI-ESO"
    mfa_totp_period_seconds: int = 30
    mfa_totp_digits: int = 6
    # Steps of clock drift accepted on either side. One step (30s) absorbs
    # ordinary phone/server skew; more than that widens the window an
    # intercepted code stays valid in.
    mfa_totp_skew_steps: int = 1
    mfa_backup_code_count: int = 10
    # Roles that must complete MFA enrolment before using the API. Empty means
    # MFA is available but never compelled.
    mfa_required_roles_raw: str = Field(default="", validation_alias="MFA_REQUIRED_ROLES")

    # ------------------------------------------------------------------
    # Threat intelligence feeds
    # ------------------------------------------------------------------
    # A directory of JSON feed files, read from disk at startup. Deliberately
    # file-based rather than fetched: AI-ESO supports air-gapped deployment,
    # and a loader that reached the internet would make the isolated case the
    # degraded one — exactly backwards for the networks that most need the
    # coverage.
    #
    # Empty means the platform runs on its small built-in baseline, which the
    # vulnerability agent reports as a coverage limit rather than hiding.
    threat_feed_directory: str = ""
    # Re-reading feeds is an administrative action, not a scheduled one: a feed
    # file changes when someone puts a new one there, and polling the disk
    # would spend I/O on the overwhelmingly common case of nothing having
    # changed.
    threat_feed_reload_enabled: bool = True

    # ------------------------------------------------------------------
    # Vault, notification, and plugin surfaces
    # ------------------------------------------------------------------
    # Revealing a stored credential re-asks for the second factor even inside a
    # valid session. A session token can be stolen; requiring possession of the
    # enrolled device at the moment of the read is what makes a stolen token
    # insufficient to drain the vault. Configurable because an install with no
    # MFA enrolment at all would otherwise have an unusable reveal endpoint —
    # but the default is on, and turning it off is a decision someone has to
    # make on purpose.
    vault_require_mfa_for_reveal: bool = True
    # A reveal must say why. Free text, recorded in the access log, and the
    # only thing that makes "this credential was read at 3am" answerable later.
    vault_reveal_purpose_min_length: int = 8
    # Ceiling on a protected document upload, in bytes. Documents are held
    # encrypted in the database rather than on a blob store, so this is a real
    # memory bound on the request path, not a policy preference.
    vault_max_document_bytes: int = 8 * 1024 * 1024
    # How many access-log rows one request may return.
    vault_access_log_page_size: int = 200

    @field_validator("database_url", mode="after")
    @classmethod
    def use_async_driver(cls, url: str) -> str:
        """
        Normalize a synchronous PostgreSQL URL to the asyncpg driver.

        Supabase, Heroku, and most hosting dashboards hand out a
        'postgresql://' URL. SQLAlchemy maps that to psycopg2, which is both
        the wrong driver for an async engine and not a dependency here — the
        failure surfaces as a confusing "No module named 'psycopg2'" rather
        than anything about the URL. Rewriting the scheme means the value
        copied from the dashboard works unchanged.
        """
        for prefix in ("postgresql://", "postgres://"):
            if url.startswith(prefix):
                return "postgresql+asyncpg://" + url[len(prefix):]
        return url

    @property
    def allowed_origins(self) -> list[str]:
        """CORS origins, accepting either a comma-separated string or a JSON list."""
        raw = (self.allowed_origins_raw or "").strip()
        if not raw:
            return []
        if raw.startswith("["):
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list):
                    return [str(o).strip() for o in parsed if str(o).strip()]
            except json.JSONDecodeError:
                pass
        return [origin.strip() for origin in raw.split(",") if origin.strip()]

    @property
    def edge_ip_allowlist_entries(self) -> list[str]:
        """CIDR ranges permitted to reach the API. Empty means no restriction."""
        return _split_csv(self.edge_ip_allowlist_raw)

    @property
    def edge_ip_denylist_entries(self) -> list[str]:
        """CIDR ranges refused outright, evaluated before the allowlist."""
        return _split_csv(self.edge_ip_denylist_raw)

    @property
    def edge_trusted_host_entries(self) -> list[str]:
        """Accepted Host header values. Empty disables the check."""
        return _split_csv(self.edge_trusted_hosts_raw)

    @property
    def mfa_required_roles(self) -> set[str]:
        """Roles for which MFA enrolment is mandatory."""
        return {role.lower() for role in _split_csv(self.mfa_required_roles_raw)}


@lru_cache()
def get_settings() -> Settings:
    return Settings()
