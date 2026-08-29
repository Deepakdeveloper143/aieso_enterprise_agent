import type {
  A2AAgentCard,
  A2AAgentsSummary,
  A2ATaskDetail,
  A2ATasksResponse,
  AgentsResponse,
  AssistantCapabilities,
  AssistantInvestigation,
  AssistantReply,
  CloudProvidersResponse,
  GeneralSettings,
  SettingsStatus,
  AISettings,
  AISettingsUpdate,
  AIConnectionTest,
  DatabaseStatus,
  DatabaseTest,
  SecuritySettings,
  AgentSettings,
  RealtimeSettings,
  Diagnostics,
  SettingsHistory,
  IncidentReviewResult,
  IncidentsResponse,
  ApprovalDetail,
  ApprovalRequest,
  AuthUser,
  CostBudgetRecord,
  CostSummary,
  DeviceGroup,
  DeviceHeartbeatRecord,
  DispatchResult,
  EndpointOperationSpec,
  EndpointTaskRecord,
  EnrollmentTokenRecord,
  EvaluationRunDetail,
  EvaluationRunSummary,
  EvaluationSuite,
  ExecutiveDashboard,
  Finding,
  InvestigationDetail,
  InvestigationPlaybook,
  InvestigationStats,
  InvestigationSummary,
  FleetSummary,
  IssuedEnrollmentToken,
  KnowledgeDocumentRecord,
  KnowledgeSearchResult,
  KnowledgeStats,
  ManagedDevice,
  ManagedDeviceDetail,
  MFAEnrollment,
  MFAStatus,
  MonitoringFrame,
  MonitoringSnapshot,
  NotificationChannelRecord,
  NotificationDeliveryRecord,
  NotificationRecord,
  NotificationStats,
  DeliveryHistory,
  CorrelatedAlerts,
  AlertTriage,
  AlertMetrics,
  AlertHealth,
  NotificationDiagnostics,
  SecureShareStatus,
  SecureShareMetrics,
  MalwareScannerStatus,
  MalwareTestResult,
  SecureFileWithShares,
  SecureShareRecord,
  SecureShareEventRecord,
  SecureUploadResult,
  CreateShareResult,
  RedeemResult,
  PushConfig,
  PushDevices,
  ObservabilityHealth,
  ChannelTestResult,
  ChannelTypeInfo,
  ProcessCostTotals,
  ProtectedDocumentResult,
  RecoveredDocument,
  RevealedSecret,
  SecretMetadata,
  VaultAccessLogEntry,
  VaultStats,
  ReportDocumentPayload,
  ReportFormatInfo,
  ReportRecord,
  ReportType,
  RepositoryScanResult,
  Scan,
  SecurityGraph,
  AttackPaths,
  NodeRisk,
  SessionMemoryEntry,
  SocDashboard,
  ScanDetail,
  ScanResult,
  ThreatFeedStatus,
  ThreatFeedSyncResult,
  ThreatFeedTestResult,
  TokenResponse,
  WorkingContext,
} from "../types";

// Absolute origin of the backend, used only in the packaged desktop app.
//
// In dev and in a browser, requests are same-origin and the Vite proxy (or the
// hosting server) forwards `/api/*` to the backend, so the origin is empty and
// paths stay relative. In a packaged Electron build the renderer loads from
// `file://`, where a relative `/api/v1` fetch resolves to `file:///api/v1` and
// fails — so the main process passes the backend URL as a launch argument,
// preload exposes it as `electronAPI.backendUrl`, and it is prepended here.
// Empty everywhere else keeps the existing web/dev behaviour byte-for-byte.
const API_ORIGIN: string =
  (typeof window !== "undefined" &&
    (window as unknown as { electronAPI?: { backendUrl?: string } }).electronAPI
      ?.backendUrl) ||
  "";

const API_PREFIX = `${API_ORIGIN}/api/v1`;
const ACCESS_KEY = "aieso.access_token";
const REFRESH_KEY = "aieso.refresh_token";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    /** Set when the server signalled that a password change is required. */
    public readonly passwordChangeRequired = false,
    /** Set when the credentials were right but a second factor is still needed. */
    public readonly mfaRequired = false,
    /** Set when the role mandates MFA and the account has not enrolled. */
    public readonly mfaEnrollmentRequired = false,
    /** The API's machine-readable error code, e.g. "UNAUTHORIZED_RECIPIENT". */
    public readonly code?: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

/** Raised when the session is gone and the user must sign in again. */
export class SessionExpiredError extends ApiError {
  constructor(message = "Your session has ended. Please sign in again.") {
    super(401, message);
    this.name = "SessionExpiredError";
  }
}

// ---------------------------------------------------------------------------
// Token storage
// ---------------------------------------------------------------------------

export const tokens = {
  access: () => localStorage.getItem(ACCESS_KEY),
  refresh: () => localStorage.getItem(REFRESH_KEY),
  set(access: string, refresh: string) {
    localStorage.setItem(ACCESS_KEY, access);
    localStorage.setItem(REFRESH_KEY, refresh);
  },
  clear() {
    localStorage.removeItem(ACCESS_KEY);
    localStorage.removeItem(REFRESH_KEY);
  },
};

type SessionEndedHandler = () => void;
let onSessionEnded: SessionEndedHandler = () => {};

export function setSessionEndedHandler(handler: SessionEndedHandler) {
  onSessionEnded = handler;
}

// ---------------------------------------------------------------------------
// Refresh, serialized
//
// The API rotates refresh tokens on every use and treats replay of an already
// rotated token as theft — it revokes the user's entire token family. So if
// several requests 401 at once and each fires its own refresh, the second and
// third replay a spent token and log the user out of everything.
//
// One in-flight refresh is shared by every caller waiting on it.
// ---------------------------------------------------------------------------

let refreshInFlight: Promise<string> | null = null;

async function refreshAccessToken(): Promise<string> {
  if (refreshInFlight) return refreshInFlight;

  const refreshToken = tokens.refresh();
  if (!refreshToken) throw new SessionExpiredError();

  refreshInFlight = (async () => {
    const response = await fetch(`${API_PREFIX}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: refreshToken }),
    });

    if (!response.ok) {
      tokens.clear();
      onSessionEnded();
      throw new SessionExpiredError();
    }

    const body = (await response.json()) as TokenResponse;
    tokens.set(body.access_token, body.refresh_token);
    return body.access_token;
  })();

  try {
    return await refreshInFlight;
  } finally {
    // Cleared regardless of outcome so a later attempt is not served a
    // rejected promise forever.
    refreshInFlight = null;
  }
}

// ---------------------------------------------------------------------------
// Request
// ---------------------------------------------------------------------------

interface RequestOptions {
  /** Skip the Authorization header and the refresh retry (login, refresh). */
  anonymous?: boolean;
  /**
   * Return the raw response instead of a parsed body.
   *
   * For endpoints that answer with a document rather than JSON — a rendered
   * CSV or HTML report — where parsing would destroy it and where the caller
   * needs the response headers.
   */
  raw?: boolean;
  /**
   * A multipart body (file upload). When set it is sent as-is and the
   * Content-Type header is left unset so the browser adds the multipart
   * boundary; `body` is ignored. Auth and the refresh retry still apply.
   */
  form?: FormData;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  options: RequestOptions = {},
): Promise<T> {
  const send = async (token: string | null): Promise<Response> => {
    const headers: Record<string, string> = {};
    // For a multipart upload the browser must set Content-Type itself so it can
    // include the boundary; setting it here would break parsing on the server.
    if (!options.form) headers["Content-Type"] = "application/json";
    if (token) headers.Authorization = `Bearer ${token}`;
    return fetch(`${API_PREFIX}${path}`, {
      method,
      headers,
      body: options.form
        ? options.form
        : body === undefined
          ? undefined
          : JSON.stringify(body),
    });
  };

  let response = await send(options.anonymous ? null : tokens.access());

  // One retry, and only for an expired access token. A 403 is an authorization
  // decision, not a stale credential — retrying it would be pointless and
  // would burn a refresh token rotation for nothing.
  if (response.status === 401 && !options.anonymous && tokens.refresh()) {
    const fresh = await refreshAccessToken();
    response = await send(fresh);
  }

  if (response.status === 204) return undefined as T;

  // Handed back before the body is touched. A rendered report is not JSON, and
  // reading it here would consume the stream the caller needs.
  if (options.raw && response.ok) return response as unknown as T;

  const payload = await response.json().catch(() => null);

  if (!response.ok) {
    const detail =
      (payload && (payload.detail ?? payload.message)) || response.statusText || "Request failed";
    // The API often returns structured errors: {"error": <code>, "message": <text>}.
    // Show the human message (not the raw JSON) and keep the code for callers that
    // want to react to a specific failure.
    const detailObj = detail && typeof detail === "object" ? (detail as Record<string, unknown>) : null;
    const message =
      typeof detail === "string"
        ? detail
        : typeof detailObj?.message === "string"
          ? (detailObj.message as string)
          : JSON.stringify(detail);
    const code = typeof detailObj?.error === "string" ? (detailObj.error as string) : undefined;

    // A 401 asking for a second factor is not an ended session — the caller is
    // mid-sign-in and has nothing to expire. Treating it as one would clear
    // storage and bounce the user back to the start of the flow they are
    // already in, making MFA impossible to complete.
    const mfaRequired = response.headers.get("X-MFA-Required") === "true";
    const mfaEnrollmentRequired =
      response.headers.get("X-MFA-Enrollment-Required") === "true";

    if (response.status === 401 && !mfaRequired) {
      tokens.clear();
      onSessionEnded();
      throw new SessionExpiredError(message);
    }
    if (mfaRequired || mfaEnrollmentRequired) {
      throw new ApiError(
        response.status,
        message,
        false,
        mfaRequired,
        mfaEnrollmentRequired,
      );
    }
    // The API sets this header when a temporary password must be replaced
    // before anything else will work.
    const passwordChange =
      response.headers.get("X-Password-Change-Required") === "true" ||
      (response.status === 403 && message.toLowerCase().includes("temporary password"));

    throw new ApiError(response.status, message, passwordChange, false, false, code);
  }

  return payload as T;
}

// Export types for use in components
export type { MonitoringFrame } from "../types";

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

export const api = {
  // --- Auth ---
  //
  // `mfaCode` is omitted on the first attempt. An account with a second factor
  // answers 401 with X-MFA-Required, and the client resubmits the whole
  // credential set with the code — there is no half-authenticated state and no
  // intermediate token to steal.
  login: (email: string, password: string, mfaCode?: string) =>
    request<TokenResponse>(
      "POST",
      "/auth/login",
      { email, password, ...(mfaCode ? { mfa_code: mfaCode } : {}) },
      { anonymous: true },
    ),

  me: () => request<AuthUser>("GET", "/auth/me"),

  // --- Settings Center ---
  //
  // The secure control plane. Reads surface real backend configuration and
  // health; the one write path (AI runtime settings) is allowlisted and
  // audited server-side. No secret is ever returned by any of these.
  generalSettings: () => request<GeneralSettings>("GET", "/settings"),
  settingsStatus: () => request<SettingsStatus>("GET", "/settings/status"),
  aiSettings: () => request<AISettings>("GET", "/settings/ai"),
  updateAiSettings: (body: AISettingsUpdate) =>
    request<AISettings>("PUT", "/settings/ai", body),
  testAiConnection: (model?: string) =>
    request<AIConnectionTest>("POST", "/settings/ai/test", model ? { model } : {}),
  databaseStatus: () => request<DatabaseStatus>("GET", "/settings/database/status"),
  testDatabase: () => request<DatabaseTest>("POST", "/settings/database/test"),
  securitySettings: () => request<SecuritySettings>("GET", "/settings/security"),
  agentSettings: () => request<AgentSettings>("GET", "/settings/agents"),
  realtimeSettings: () => request<RealtimeSettings>("GET", "/settings/realtime"),
  diagnostics: () => request<Diagnostics>("GET", "/settings/diagnostics"),
  settingsHistory: (limit = 50) =>
    request<SettingsHistory>("GET", `/settings/history?limit=${limit}`),

  changePassword: (currentPassword: string, newPassword: string) =>
    request<{ detail: string }>("POST", "/auth/change-password", {
      current_password: currentPassword,
      new_password: newPassword,
    }),

  logout: async () => {
    const refresh = tokens.refresh();
    if (refresh) {
      // A failure here must not strand the user in a signed-in UI.
      await request("POST", "/auth/logout", { refresh_token: refresh }).catch(() => undefined);
    }
    tokens.clear();
  },

  // --- Approvals: the product's core loop ---
  listApprovals: (status = "pending") =>
    request<{ total: number; status: string; approvals: ApprovalRequest[] }>(
      "GET",
      `/approvals?status=${encodeURIComponent(status)}`,
    ),

  getApproval: (id: string) => request<ApprovalDetail>("GET", `/approvals/${id}`),

  approve: (id: string, notes?: string) =>
    request<{ approval: ApprovalRequest; workflow_stage: string; next_step: string }>(
      "POST",
      `/approvals/${id}/approve`,
      { notes: notes || null },
    ),

  reject: (id: string, reason: string) =>
    request<{ approval: ApprovalRequest; workflow_stage: string }>(
      "POST",
      `/approvals/${id}/reject`,
      { reason },
    ),

  // --- Findings ---
  listFindings: (
    filters: {
      severity?: string;
      remediation_status?: string;
      finding_type?: string;
      limit?: number;
    } = {},
  ) => {
    const params = new URLSearchParams();
    if (filters.severity) params.set("severity", filters.severity);
    if (filters.remediation_status) params.set("remediation_status", filters.remediation_status);
    // Server-side exact match — the backend supports filtering by finding_type,
    // which is how domain views (identity_risk, etc.) stay a real query rather
    // than a client-side guess.
    if (filters.finding_type) params.set("finding_type", filters.finding_type);
    params.set("limit", String(filters.limit ?? 100));
    return request<{ total: number; findings: Finding[] }>("GET", `/findings?${params}`);
  },

  getFinding: (id: string) => request<Finding>("GET", `/findings/${id}`),

  // --- Scans ---
  listScans: () => request<{ total: number; scans: Scan[] }>("GET", "/scans"),

  getScan: (scanId: string) => request<ScanDetail>("GET", `/scans/${scanId}`),

  securityGraph: () => request<SecurityGraph>("GET", "/security-graph"),
  securityGraphAttackPaths: () => request<AttackPaths>("GET", "/security-graph/attack-paths"),
  securityGraphNodeRisk: (nodeType: string, nodeId: string) =>
    request<NodeRisk>("GET", `/security-graph/node/${nodeType}/${encodeURIComponent(nodeId)}/risk`),

  threatFeedStatus: () => request<ThreatFeedStatus>("GET", "/threat-intel/feeds/status"),
  threatFeedSync: () => request<ThreatFeedSyncResult>("POST", "/threat-intel/feeds/sync"),
  threatFeedTestConnection: () =>
    request<ThreatFeedTestResult>("POST", "/threat-intel/feeds/test-connection"),

  runScan: (agentType: string, scanType = "quick") =>
    request<ScanResult>("POST", "/scans/run", { agent_type: agentType, scan_type: scanType }),

  /**
   * Upload a source repository (.zip) for a DevSecOps scan.
   *
   * The archive is extracted and scanned server-side by the github agent, then
   * deleted — it is never stored. Findings flow through the same pipeline as
   * any scan, so the result is the standard pipeline counters plus a
   * `repository` block. The browser sets the multipart boundary itself.
   */
  scanRepository: (file: File, scanType: "quick" | "full" = "full") => {
    const form = new FormData();
    form.append("file", file);
    form.append("scan_type", scanType);
    return request<RepositoryScanResult>("POST", "/scans/repository", undefined, { form });
  },

  /**
   * Scan a public repository by URL.
   *
   * The backend validates the URL against a provider allowlist (the SSRF
   * control), clones it into an isolated workspace with hooks/submodules
   * disabled and nothing executed, scans it, and deletes it. Same pipeline as
   * every other scan.
   */
  scanRepositoryUrl: (
    repositoryUrl: string,
    profile: "quick" | "full" = "full",
    ref?: string,
  ) =>
    request<RepositoryScanResult>("POST", "/scans/repository/url", {
      repository_url: repositoryUrl,
      profile,
      ...(ref && ref.trim() ? { ref: ref.trim() } : {}),
    }),

  // --- Dashboards ---
  // Totals are aggregated server-side. Deriving them from a paginated list
  // would under-report as soon as the estate outgrows one page.
  executiveDashboard: () => request<ExecutiveDashboard>("GET", "/dashboard/executive"),
  socDashboard: () => request<SocDashboard>("GET", "/dashboard/soc"),

  // --- Agents ---
  listAgents: () => request<AgentsResponse>("GET", "/agents"),

  // --- Cloud posture readiness ---
  //
  // A network-free probe of whether AWS/Azure can be scanned. Never contacts a
  // cloud account; an unconfigured provider is reported as not ready, never as
  // clean. The scan itself is the standard cloud_security agent via runScan.
  cloudProviders: () => request<CloudProvidersResponse>("GET", "/cloud/providers"),

  // --- Incidents ---
  //
  // Reconstructed on each call from records the platform already keeps —
  // clustered by time, not causation. There is no incident id: the response is
  // a fresh view of a window, so it is fetched by window rather than fetched by
  // key.
  listIncidents: (days = 7, deviceId?: string) => {
    const params = new URLSearchParams({ days: String(days) });
    if (deviceId) params.set("device_id", deviceId);
    return request<IncidentsResponse>("GET", `/incidents?${params}`);
  },

  /**
   * Run the incident-response agent over the reconstructed incidents.
   *
   * Read-only: it reasons across incidents (what is still uncontained, which
   * techniques recur, how long containment takes) and executes nothing. Answers
   * questions a severity-sorted queue cannot.
   */
  reviewIncidents: (days = 30) =>
    request<IncidentReviewResult>("POST", `/incidents/review?days=${days}`),

  // --- A2A: the agent-to-agent fabric ---
  //
  // Discovery reads the live registry, so a card can never claim a capability
  // the agent does not offer. The task ledger is the durable record of every
  // A2A hop; a chain shares one correlation id across its hops, so filtering by
  // it reconstructs a whole Supervisor → Security → … → Verification flow.
  listA2AAgents: () => request<A2AAgentsSummary>("GET", "/a2a/agents"),

  getA2AAgentCard: (agentId: string) =>
    request<A2AAgentCard>("GET", `/a2a/agents/${encodeURIComponent(agentId)}/card`),

  listA2ATasks: (filters: { correlationId?: string; limit?: number } = {}) => {
    const params = new URLSearchParams({ limit: String(filters.limit ?? 50) });
    if (filters.correlationId) params.set("correlation_id", filters.correlationId);
    return request<A2ATasksResponse>("GET", `/a2a/tasks?${params}`);
  },

  getA2ATask: (taskId: string) =>
    request<A2ATaskDetail>("GET", `/a2a/tasks/${encodeURIComponent(taskId)}`),

  // Cooperative cancellation. A task not running in the process it reaches
  // reports `cancelled: false` rather than pretending to have stopped it.
  cancelA2ATask: (taskId: string) =>
    request<{ task_id: string; cancelled: boolean }>(
      "POST",
      `/a2a/tasks/${encodeURIComponent(taskId)}/cancel`,
    ),

  // --- Security Copilot ---
  //
  // The browser calls the backend; the backend calls Groq. The reply carries
  // its own provenance (`llm_used`, `degraded_reason`, citations, tools_used),
  // so the UI can show whether a model was involved and what data it read.
  // The assistant can never remediate — that path is the approval queue.
  assistantChat: (message: string, sessionId?: string, mode = "general") =>
    request<AssistantReply>("POST", "/security-assistant/chat", {
      message,
      mode,
      ...(sessionId ? { session_id: sessionId } : {}),
    }),

  assistantCapabilities: () =>
    request<AssistantCapabilities>("GET", "/security-assistant/capabilities"),

  // Start a real, read-only multi-agent investigation from a plain-language
  // question. Requires scan:run. The backend refuses (422) any query that asks
  // for an action — remediation only ever runs from the approval queue.
  assistantInvestigate: (query: string, sessionId?: string, start = true) =>
    request<AssistantInvestigation>("POST", "/security-assistant/investigate", {
      query,
      start,
      ...(sessionId ? { session_id: sessionId } : {}),
    }),

  // --- Multi-factor authentication ---
  //
  // `enroll` returns the shared secret. It is returned exactly once and never
  // again, so the caller must render it immediately rather than caching it for
  // a later screen — there is no endpoint that can hand it back.
  mfaStatus: () => request<MFAStatus>("GET", "/auth/mfa/status"),

  mfaEnroll: () => request<MFAEnrollment>("POST", "/auth/mfa/enroll"),

  /** Returns the backup codes, which are also shown only once. */
  mfaConfirm: (code: string) =>
    request<{ enrolled: boolean; backup_codes: string[]; warning: string }>(
      "POST",
      "/auth/mfa/confirm",
      { code },
    ),

  mfaVerify: (code: string) =>
    request<{ verified: boolean }>("POST", "/auth/mfa/verify", { code }),

  mfaRegenerateBackupCodes: (code: string) =>
    request<{ backup_codes: string[]; previous_codes_invalidated: boolean }>(
      "POST",
      "/auth/mfa/backup-codes/regenerate",
      { code },
    ),

  mfaDisable: (code: string) =>
    request<{ enrolled: boolean }>("POST", "/auth/mfa/disable", { code }),

  // --- Cost ---
  costSummary: (days = 30) =>
    request<CostSummary>("GET", `/cost/summary?days=${encodeURIComponent(String(days))}`),

  costCurrentPeriod: () => request<CostSummary>("GET", "/cost/current-period"),

  costProcessTotals: () => request<ProcessCostTotals>("GET", "/cost/process"),

  listBudgets: () =>
    request<{ organization_id: string; budgets: CostBudgetRecord[] }>("GET", "/cost/budgets"),

  setBudget: (payload: {
    limit_usd: number;
    period?: "daily" | "weekly" | "monthly";
    operation?: string | null;
    enforced?: boolean;
    alert_threshold_ratio?: number;
    notes?: string | null;
  }) => request<{ budget_id: string; status: unknown }>("PUT", "/cost/budgets", payload),

  // --- Agent evaluation ---
  evaluationSuites: () =>
    request<{ suites: EvaluationSuite[] }>("GET", "/evaluation/suites"),

  // Runs synchronously: the suites inspect synthetic hosts rather than real
  // ones, so a caller asking whether detection still works gets the answer
  // instead of a job id to poll.
  runEvaluation: (suite = "all") =>
    request<EvaluationRunDetail>("POST", "/evaluation/runs", { suite }),

  listEvaluationRuns: (suite?: string, limit = 20) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (suite) params.set("suite", suite);
    return request<{ runs: EvaluationRunSummary[] }>("GET", `/evaluation/runs?${params}`);
  },

  getEvaluationRun: (id: string) =>
    request<EvaluationRunDetail>("GET", `/evaluation/runs/${id}`),

  // --- Assistant session memory ---
  sessionMemory: (sessionId: string) =>
    request<WorkingContext>("GET", `/assistant/sessions/${sessionId}/memory`),

  sessionMemoryEntries: (sessionId: string) =>
    request<{ entries: SessionMemoryEntry[] }>(
      "GET",
      `/assistant/sessions/${sessionId}/memory/entries`,
    ),

  rememberInSession: (
    sessionId: string,
    payload: {
      content: string;
      kind?: string;
      memory_key?: string | null;
      importance?: number;
      is_pinned?: boolean;
    },
  ) => request<SessionMemoryEntry>("POST", `/assistant/sessions/${sessionId}/memory`, payload),

  forgetInSession: (sessionId: string, entryId: string) =>
    request<void>("DELETE", `/assistant/sessions/${sessionId}/memory/${entryId}`),

  // --- Observability ---
  // Reports whether the supporting layers are keeping up, without disclosing
  // any measurement, so it is safe to poll from any signed-in surface.
  observabilityHealth: () =>
    request<ObservabilityHealth>("GET", "/observability/health", undefined, {
      anonymous: true,
    }),

  metricsSnapshot: () =>
    request<{ generated_at: string; metrics: Record<string, unknown> }>(
      "GET",
      "/observability/metrics.json",
    ),

  // --- Fleet management ---
  fleetSummary: () => request<FleetSummary>("GET", "/management/fleet/summary"),

  listManagedDevices: (
    filters: { group_id?: string; status?: string; limit?: number; offset?: number } = {},
  ) => {
    const params = new URLSearchParams();
    if (filters.group_id) params.set("group_id", filters.group_id);
    if (filters.status) params.set("device_status", filters.status);
    params.set("limit", String(filters.limit ?? 100));
    params.set("offset", String(filters.offset ?? 0));
    return request<{ total: number; devices: ManagedDevice[] }>(
      "GET",
      `/management/devices?${params}`,
    );
  },

  getManagedDevice: (id: string) =>
    request<ManagedDeviceDetail>("GET", `/management/devices/${id}`),

  deviceHeartbeats: (id: string, hours = 24) =>
    request<{ device_id: string; hours: number; heartbeats: DeviceHeartbeatRecord[] }>(
      "GET",
      `/management/devices/${id}/heartbeats?hours=${hours}`,
    ),

  // Cuts the endpoint off from the management plane. The device record is
  // kept — its findings and audit history are usually why it was revoked.
  revokeDevice: (id: string, reason: string) =>
    request<{ device_id: string; revoked: boolean }>(
      "POST",
      `/management/devices/${id}/revoke`,
      { reason },
    ),

  // --- Device groups ---
  listDeviceGroups: () =>
    request<{ groups: DeviceGroup[] }>("GET", "/management/groups"),

  createDeviceGroup: (payload: {
    name: string;
    description?: string | null;
    priority?: number;
  }) => request<DeviceGroup>("POST", "/management/groups", payload),

  // Declarative: this replaces the membership rather than adding to it, so the
  // result does not depend on what the group held when the page was loaded.
  setDeviceGroupMembers: (groupId: string, deviceIds: string[]) =>
    request<{ group_id: string; members: number; rejected: number }>(
      "PUT",
      `/management/groups/${groupId}/devices`,
      { device_ids: deviceIds },
    ),

  // --- Enrollment ---
  // The token is returned exactly once. Render it immediately; there is no
  // endpoint that can hand it back, only revoke and reissue.
  issueEnrollmentToken: (payload: {
    label: string;
    max_uses?: number;
    ttl_hours?: number;
    device_group_id?: string | null;
  }) => request<IssuedEnrollmentToken>("POST", "/management/enrollment-tokens", payload),

  listEnrollmentTokens: () =>
    request<{ tokens: EnrollmentTokenRecord[] }>("GET", "/management/enrollment-tokens"),

  revokeEnrollmentToken: (id: string) =>
    request<{ token_id: string; revoked: boolean }>(
      "DELETE",
      `/management/enrollment-tokens/${id}`,
    ),

  // --- Remote operations ---
  // The catalogue of what an endpoint will accept. Anything absent from this
  // list cannot be asked of a device through the API at all.
  listEndpointOperations: () =>
    request<{ operations: EndpointOperationSpec[] }>("GET", "/management/operations"),

  dispatchEndpointTask: (payload: {
    operation: string;
    device_ids?: string[];
    group_id?: string;
    parameters?: Record<string, unknown>;
    /** Required for any operation whose `changes_state` is true. */
    approval_request_id?: string;
    priority?: number;
  }) => request<DispatchResult>("POST", "/management/tasks", payload),

  listEndpointTasks: (filters: { device_id?: string; status?: string; limit?: number } = {}) => {
    const params = new URLSearchParams();
    if (filters.device_id) params.set("device_id", filters.device_id);
    if (filters.status) params.set("task_status", filters.status);
    params.set("limit", String(filters.limit ?? 100));
    return request<{ tasks: EndpointTaskRecord[] }>("GET", `/management/tasks?${params}`);
  },

  cancelEndpointTask: (id: string) =>
    request<{ task_id: string; status: string }>("POST", `/management/tasks/${id}/cancel`),

  // --- Live monitoring ---
  monitoringSnapshot: () =>
    request<MonitoringSnapshot>("GET", "/monitoring/snapshot"),

  // --- Knowledge base ---
  // Writing to the corpus is a governance action: what goes in here is what
  // the assistant cites back to analysts as organizational requirement.
  ingestDocument: (payload: {
    title: string;
    source: string;
    content: string;
    document_type?: string;
    version?: string | null;
    owner?: string | null;
    effective_from?: string | null;
    review_due?: string | null;
    tags?: string[] | null;
  }) =>
    request<{ id: string; title: string; chunk_count: number; token_estimate: number }>(
      "POST",
      "/knowledge/documents",
      payload,
    ),

  listKnowledgeDocuments: () =>
    request<{ documents: KnowledgeDocumentRecord[] }>("GET", "/knowledge/documents"),

  removeKnowledgeDocument: (id: string) =>
    request<void>("DELETE", `/knowledge/documents/${id}`),

  /**
   * Search the corpus.
   *
   * Check `is_empty` before rendering an answer. Ranking always returns
   * something, so an empty result is the corpus saying it does not cover the
   * question — presenting a weak hit as an answer is how a UI ends up quoting
   * an irrelevant policy with apparent authority.
   */
  searchKnowledge: (query: string, limit = 5, maxTokens = 2000) =>
    request<KnowledgeSearchResult>("POST", "/knowledge/search", {
      query,
      limit,
      max_tokens: maxTokens,
    }),

  knowledgeStats: () => request<KnowledgeStats>("GET", "/knowledge/stats"),

  // --- Reports ---
  reportTypes: () =>
    request<{ report_types: ReportType[]; formats: ReportFormatInfo[] }>(
      "GET",
      "/reports/types",
    ),

  /**
   * Generate a report as JSON.
   *
   * Every figure is computed from recorded data. `ai_generated_summary` says
   * whether the prose around them came from a model — surface that distinction
   * rather than presenting the whole document as one thing.
   */
  generateReport: (payload: {
    report_type?: ReportType;
    days?: number;
    include_narrative?: boolean;
  }) =>
    request<ReportDocumentPayload>("POST", "/reports/generate", {
      ...payload,
      output_format: "json",
    }),

  /**
   * Generate a report as a downloadable document.
   *
   * Returns a Blob rather than a string, because PDF and XLSX are binary and
   * reading them as text corrupts them silently — the file downloads, opens,
   * and is broken. Text formats round-trip through a Blob unharmed, so one
   * path serves both and no call site has to know which is which.
   *
   * PDF and XLSX require reportlab and openpyxl on the server. Check
   * `reportTypes()` for what this deployment can actually produce rather than
   * offering a format that will 422.
   */
  downloadReport: async (payload: {
    report_type?: ReportType;
    days?: number;
    output_format: "csv" | "markdown" | "html" | "pdf" | "xlsx";
    include_narrative?: boolean;
  }): Promise<{ blob: Blob; filename: string; reportId: string | null }> => {
    // `raw` because the body is a rendered document, not JSON — parsing it
    // would destroy it, and the report id travels in a header.
    const response = await request<Response>(
      "POST",
      "/reports/generate",
      payload,
      { raw: true },
    );

    // The server names the file; fall back to something sensible rather than
    // letting the browser save "generate".
    const disposition = response.headers.get("Content-Disposition") || "";
    const match = /filename="([^"]+)"/.exec(disposition);

    return {
      blob: await response.blob(),
      filename:
        match?.[1] ??
        `aieso-report.${payload.output_format}`,
      reportId: response.headers.get("X-Report-ID"),
    };
  },

  /** Save a generated report to disk through the browser. */
  saveReport: (blob: Blob, filename: string): void => {
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    link.click();
    // Released immediately: an object URL holds the whole document in memory
    // until it is revoked, and a session that generates several large reports
    // would otherwise keep every one of them alive.
    URL.revokeObjectURL(url);
  },

  listReports: (reportType?: ReportType, limit = 50) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (reportType) params.set("report_type", reportType);
    return request<{ reports: ReportRecord[] }>("GET", `/reports?${params}`);
  },

  getReport: (id: string) =>
    request<{ id: string; content: ReportDocumentPayload }>("GET", `/reports/${id}`),

  // --- Investigations: multi-agent orchestration ---
  //
  // Creation returns as soon as the plan is persisted, not when the agents
  // finish. An investigation runs for minutes; a client that waits for the
  // response would appear hung. Poll the detail endpoint, or watch the live
  // stream, for progress.
  investigationPlaybooks: () =>
    request<{ playbooks: InvestigationPlaybook[]; stages: string[] }>(
      "GET",
      "/investigations/playbooks",
    ),

  createInvestigation: (payload: {
    investigation_type: string;
    title?: string | null;
    device_id?: string | null;
    parameters?: Record<string, unknown>;
    /** False to review the plan before any agent runs. */
    start?: boolean;
  }) =>
    request<InvestigationDetail & { started: boolean; note: string }>(
      "POST",
      "/investigations",
      payload,
    ),

  listInvestigations: (
    filters: { limit?: number; stage?: string; active_only?: boolean } = {},
  ) => {
    const params = new URLSearchParams({ limit: String(filters.limit ?? 50) });
    if (filters.stage) params.set("stage", filters.stage);
    if (filters.active_only) params.set("active_only", "true");
    return request<{
      organization_id: string;
      count: number;
      investigations: InvestigationSummary[];
    }>("GET", `/investigations?${params}`);
  },

  /** The task graph and the persisted stage timeline, for the progress view. */
  getInvestigation: (id: string) =>
    request<InvestigationDetail>("GET", `/investigations/${id}`),

  runInvestigation: (id: string) =>
    request<{ id: string; started: boolean }>("POST", `/investigations/${id}/run`),

  /**
   * Stop an investigation.
   *
   * Safe at any point: every agent an investigation dispatches is read-only,
   * so there is no partially applied change to unwind.
   */
  cancelInvestigation: (id: string, reason: string) =>
    request<InvestigationSummary>("POST", `/investigations/${id}/cancel`, { reason }),

  /** Hand it to a person. Terminal for the engine. */
  escalateInvestigation: (id: string, reason: string) =>
    request<InvestigationSummary>("POST", `/investigations/${id}/escalate`, { reason }),

  investigationStats: () => request<InvestigationStats>("GET", "/investigations/stats"),

  // --- Secure vault ---
  //
  // Only `revealSecret` produces a value. Everything else here is metadata, by
  // construction rather than by convention — there is no listing shape that
  // could carry a plaintext into a cache, a console log, or a crash report.
  listSecrets: (includeInactive = false) =>
    request<{ organization_id: string; count: number; secrets: SecretMetadata[] }>(
      "GET",
      `/vault/secrets?include_inactive=${includeInactive}`,
    ),

  /** Writing an existing name is a rotation: the version increments. */
  putSecret: (
    name: string,
    payload: {
      value: string;
      secret_type?: string;
      description?: string | null;
      rotate_after_days?: number | null;
      expires_at?: string | null;
      allowed_roles?: string[] | null;
      tags?: string[] | null;
    },
  ) => request<SecretMetadata>("PUT", `/vault/secrets/${encodeURIComponent(name)}`, payload),

  /**
   * Decrypt one secret.
   *
   * A POST rather than a GET on purpose: a GET carrying a secret's name lands
   * in access logs, proxy logs, browser history, and referrer headers, and is
   * replayed by anyone who presses reload.
   *
   * `purpose` is recorded permanently and is the only thing that makes "this
   * credential was read at 3am" answerable afterwards. The result must not be
   * cached — hand it straight to the component that displays it.
   */
  revealSecret: (name: string, purpose: string, mfaCode?: string) =>
    request<RevealedSecret>("POST", `/vault/secrets/${encodeURIComponent(name)}/reveal`, {
      purpose,
      ...(mfaCode ? { mfa_code: mfaCode } : {}),
    }),

  /** Destroys the ciphertext. The row and its read history survive. */
  deleteSecret: (name: string) =>
    request<void>("DELETE", `/vault/secrets/${encodeURIComponent(name)}`),

  vaultAccessLog: (filters: { limit?: number; outcome?: string; secret_name?: string } = {}) => {
    const params = new URLSearchParams({ limit: String(filters.limit ?? 100) });
    if (filters.outcome) params.set("outcome", filters.outcome);
    if (filters.secret_name) params.set("secret_name", filters.secret_name);
    return request<{ organization_id: string; count: number; entries: VaultAccessLogEntry[] }>(
      "GET",
      `/vault/access-log?${params}`,
    );
  },

  /**
   * Issue a new key-encryption key.
   *
   * Existing secrets keep working on the previous version until rewrapped. A
   * partial rotation is a normal state, not a broken one — which is what makes
   * rotating affordable at all.
   */
  rotateVaultKey: () =>
    request<{ organization_id: string; key_version: number; algorithm: string; note: string }>(
      "POST",
      "/vault/keys/rotate",
    ),

  rewrapVault: (batch = 200) =>
    request<{
      organization_id: string;
      rewrapped: number;
      remaining: number;
      key_version: number | null;
    }>("POST", `/vault/keys/rewrap?batch=${batch}`),

  vaultStats: () => request<VaultStats>("GET", "/vault/stats"),

  /**
   * Seal a document.
   *
   * The recovery identifier comes back exactly once and only its digest is
   * stored, so render it immediately — no endpoint can hand it out again.
   */
  protectDocument: (payload: {
    filename: string;
    content_base64: string;
    classification?: string;
    content_type?: string | null;
    detected_categories?: string[] | null;
    expires_at?: string | null;
  }) => request<ProtectedDocumentResult>("POST", "/vault/documents", payload),

  /**
   * Open a protected document.
   *
   * The identifier travels in the body rather than the path so it stays out of
   * access logs and browser history. Holding it is not sufficient on its own —
   * this also requires a session in the owning organization.
   */
  recoverDocument: (recoveryId: string) =>
    request<RecoveredDocument>("POST", "/vault/documents/recover", {
      recovery_id: recoveryId,
    }),

  // --- Notifications ---
  listNotifications: (
    filters: { limit?: number; unacknowledged_only?: boolean; severity?: string } = {},
  ) => {
    const params = new URLSearchParams({ limit: String(filters.limit ?? 50) });
    if (filters.unacknowledged_only) params.set("unacknowledged_only", "true");
    if (filters.severity) params.set("severity", filters.severity);
    return request<{ organization_id: string; count: number; notifications: NotificationRecord[] }>(
      "GET",
      `/notifications?${params}`,
    );
  },

  acknowledgeNotification: (id: string) =>
    request<{ notification_id: string; acknowledged: boolean }>(
      "POST",
      `/notifications/${id}/acknowledge`,
    ),

  notificationDeliveries: (id: string) =>
    request<{
      notification_id: string;
      count: number;
      deliveries: NotificationDeliveryRecord[];
    }>("GET", `/notifications/${id}/deliveries`),

  listNotificationChannels: () =>
    request<{
      organization_id: string;
      channels: NotificationChannelRecord[];
      available_types: ChannelTypeInfo[];
    }>("GET", "/notifications/channels"),

  /**
   * Register a delivery route.
   *
   * `config` carries addresses and endpoints only. A credential-shaped key is
   * refused outright with CREDENTIAL_IN_CONFIG — channel configuration is not
   * encrypted, so a password pasted here would sit in every backup.
   */
  createNotificationChannel: (payload: {
    name: string;
    channel_type: string;
    config: Record<string, unknown>;
    credential_secret_name?: string | null;
    minimum_severity?: string;
  }) =>
    request<{
      id: string;
      name: string;
      channel_type: string;
      minimum_severity: string;
      credential_secret_name: string | null;
      is_enabled: boolean;
    }>("POST", "/notifications/channels", payload),

  /** Re-enabling also clears the consecutive-failure count. */
  updateNotificationChannel: (
    id: string,
    payload: {
      is_enabled?: boolean;
      minimum_severity?: string;
      credential_secret_name?: string | null;
    },
  ) => request<NotificationChannelRecord>("PATCH", `/notifications/channels/${id}`, payload),

  deleteNotificationChannel: (id: string) =>
    request<void>("DELETE", `/notifications/channels/${id}`),

  /**
   * Send a real message through one channel.
   *
   * A real send, not a simulation, and dispatched at `critical` so a
   * high-severity-only channel does not skip its own test and report success
   * while proving nothing.
   */
  testNotificationChannel: (id: string, title?: string) =>
    request<ChannelTestResult>(
      "POST",
      `/notifications/channels/${id}/test`,
      title ? { title } : {},
    ),

  retryNotifications: (limit = 100) =>
    request<{ organization_id: string; retried: number }>(
      "POST",
      `/notifications/retry?limit=${limit}`,
    ),

  notificationStats: () => request<NotificationStats>("GET", "/notifications/stats"),

  // Organization-wide delivery history and FCM push device registration.
  deliveryHistory: (limit = 100, status?: string) =>
    request<DeliveryHistory>(
      "GET",
      `/notifications/deliveries?limit=${limit}${status ? `&status=${status}` : ""}`,
    ),
  // Alert intelligence — correlation, triage, and quality/health, all derived
  // from real notification data (finding:read).
  correlatedAlerts: (days = 7) =>
    request<CorrelatedAlerts>("GET", `/notifications/correlated?days=${days}`),
  alertTriage: (id: string) =>
    request<AlertTriage>("GET", `/notifications/${id}/triage`),
  alertMetrics: (days = 7) =>
    request<AlertMetrics>("GET", `/notifications/metrics?days=${days}`),
  alertHealth: () => request<AlertHealth>("GET", "/notifications/health"),
  notificationDiagnostics: (days = 7) =>
    request<NotificationDiagnostics>("GET", `/notifications/diagnostics?days=${days}`),

  // --- Quantum-Safe Secure Share ---
  secureShareStatus: () => request<SecureShareStatus>("GET", "/secure-share/status"),
  secureShareMetrics: () => request<SecureShareMetrics>("GET", "/secure-share/metrics"),
  malwareScannerStatus: () => request<MalwareScannerStatus>("GET", "/security/malware/status"),
  malwareScannerTest: () => request<MalwareTestResult>("POST", "/security/malware/test"),
  secureShareMyFiles: () =>
    request<{ files: SecureFileWithShares[]; count: number }>("GET", "/secure-share/my-files"),
  secureShareReceived: () =>
    request<{ shares: SecureShareRecord[]; count: number }>("GET", "/secure-share/received"),
  secureShareAudit: (limit = 100) =>
    request<{ events: SecureShareEventRecord[]; count: number }>("GET", `/secure-share/audit?limit=${limit}`),
  secureShareUpload: (file: File, classification: string) => {
    const form = new FormData();
    form.append("file", file);
    form.append("classification", classification);
    return request<SecureUploadResult>("POST", "/secure-share/upload", undefined, { form });
  },
  secureShareCreate: (fileId: string, payload: { recipient: string; expiration: string; max_downloads: number }) =>
    request<CreateShareResult>("POST", `/secure-share/${fileId}/create-share`, payload),
  secureShareRedeem: (reference: string, secret: string) =>
    request<RedeemResult>("POST", "/secure-share/redeem", { reference, secret }),
  secureShareRevoke: (shareId: string) =>
    request<SecureShareRecord>("DELETE", `/secure-share/${shareId}`),
  /** Downloads the decrypted file as a Blob (bytes never pass through JSON). */
  secureShareDownload: async (shareId: string, secret: string): Promise<{ blob: Blob; filename: string }> => {
    const response = await request<Response>(
      "POST",
      `/secure-share/${encodeURIComponent(shareId)}/download`,
      { secret },
      { raw: true },
    );
    const disposition = response.headers.get("Content-Disposition") || "";
    const match = /filename="?([^"]+)"?/.exec(disposition);
    return { blob: await response.blob(), filename: match ? match[1] : "download" };
  },

  pushConfig: () => request<PushConfig>("GET", "/notifications/push/config"),
  listPushDevices: () => request<PushDevices>("GET", "/notifications/push/devices"),
  registerPushDevice: (payload: { token: string; platform: string; label?: string }) =>
    request<{ id: string; platform: string; is_enabled: boolean }>(
      "POST",
      "/notifications/push/register",
      payload,
    ),
  deletePushDevice: (id: string) =>
    request<void>("DELETE", `/notifications/push/devices/${id}`),

  /**
   * Open the live fleet stream.
   *
   * The stream carries no history: everything on it is already durably
   * recorded, so a client that missed frames re-reads `monitoringSnapshot`
   * rather than replaying stale events. The server closes the socket at its
   * maximum lifetime — long-lived sockets outlive the authorization that
   * opened them — so `onClose` should reconnect and re-snapshot.
   *
   * The token travels as a query parameter because browsers cannot set headers
   * on a WebSocket handshake. It is short-lived and verified exactly like an
   * HTTP one, but it does reach access logs, which is why the connection is
   * capped rather than left open indefinitely.
   */
  openMonitoringStream: (options: {
    onFrame: (frame: MonitoringFrame) => void;
    onClose?: (event: CloseEvent) => void;
    onError?: (event: Event) => void;
    deviceIds?: string[];
    minSeverity?: string;
  }): WebSocket | null => {
    const token = tokens.access();
    if (!token) return null;

    const params = new URLSearchParams({ token });
    if (options.deviceIds?.length) params.set("devices", options.deviceIds.join(","));
    if (options.minSeverity) params.set("min_severity", options.minSeverity);

    // The backend origin in the packaged desktop app, the page's own origin in
    // dev/web (where the proxy forwards it). `API_PREFIX` is not reused here —
    // it already embeds `API_ORIGIN`, so combining it with an origin again
    // would double it.
    const httpOrigin = API_ORIGIN || window.location.origin;
    const wsOrigin = httpOrigin.replace(/^http/, "ws");
    const socket = new WebSocket(`${wsOrigin}/api/v1/monitoring/stream?${params}`);

    socket.onmessage = (message) => {
      try {
        options.onFrame(JSON.parse(message.data) as MonitoringFrame);
      } catch {
        // A malformed frame is not worth tearing the stream down for; the
        // next one is a fraction of a second away.
      }
    };
    if (options.onClose) socket.onclose = options.onClose;
    if (options.onError) socket.onerror = options.onError;
    return socket;
  },
};
