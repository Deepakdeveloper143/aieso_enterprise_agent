// Mirrors the API's response shapes. Organization scope is never sent by the
// client: the backend derives it from the bearer token, and passing another
// tenant's id is rejected with 403.

export type Severity = "critical" | "high" | "medium" | "low" | "informational";
export type RiskLevel = "critical" | "high" | "medium" | "low" | "minimal";

export interface AuthUser {
  id: string;
  email: string;
  role: string;
  organization_id: string;
  full_name: string;
  must_change_password: boolean;
  permissions: string[];
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: AuthUser;
}

// Threat-intelligence enrichment persisted on a finding. Present only on the
// detail endpoint (GET /findings/{id}), and only when the finding was enriched.
// Every field is read from what the enrichment service stored — never synthesized.
export interface ThreatIndicatorMatch {
  value: string;
  field: string;
  indicator_type: string;
  confidence: string;
  source: string;
  description: string | null;
  malware_family: string | null;
  techniques: string[];
}

export interface ThreatVulnerability {
  cve_id: string;
  title: string;
  description: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  severity: string | null;
  is_known_exploited: boolean;
  kev_due_date: string | null;
  has_public_exploit: boolean;
  patch_available: boolean;
  remediation_priority: string | null;
  affected_products: string[];
  techniques: string[];
}

export interface FindingThreatContext {
  indicator_matches: ThreatIndicatorMatch[];
  vulnerabilities: ThreatVulnerability[];
  technique: Record<string, unknown>;
  severity_uplift: string | null;
  confidence_delta: number;
  added_tags: string[];
  rationale: string[];
  active_exploitation: boolean;
}

export interface Finding {
  id: string;
  scan_id: string;
  organization_id: string;
  device_id: string | null;
  finding_type: string;
  severity: Severity;
  title: string;
  description: string;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  cve_id: string | null;
  cvss_score: number | null;
  asset_path: string | null;
  remediation_status: string;
  confidence_score: number;
  false_positive_score: number;
  risk_score: number;
  occurrence_count: number;
  tags: string[];
  created_at: string;
  updated_at: string;
  /** Populated only by the detail endpoint, and only when enriched. */
  threat_intelligence?: FindingThreatContext | null;
}

export interface ApprovalRequest {
  id: string;
  workflow_state_id: string;
  finding_id: string;
  organization_id: string;
  title: string;
  description: string;
  action_summary: string;
  risk_level: RiskLevel;
  status: "pending" | "approved" | "rejected" | "expired";
  /**
   * A row can be `status: "pending"` and past its deadline at once, which the
   * status alone does not convey. Approving one of those is refused server-side.
   */
  is_expired: boolean;
  expires_at: string | null;
  decided_by: string | null;
  decided_at: string | null;
  decision_notes: string | null;
  created_at: string;
}

export interface ApprovalDetail extends ApprovalRequest {
  /** Whether *this* caller may decide an approval at this risk level. */
  can_decide: boolean;
  finding: {
    id: string;
    finding_type: string;
    severity: Severity;
    risk_score: number;
    asset_path: string | null;
    mitre_technique: string | null;
    occurrence_count: number;
    remediation_status: string;
  } | null;
  recommendation: {
    summary: string;
    steps: string[];
    rollback_plan: string | null;
    effort_estimate: string | null;
  } | null;
}

export interface Scan {
  id: string;
  agent_type: string;
  scan_type: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number | null;
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
}

export interface ScanResult {
  scan_id: string;
  findings_ingested: number;
  findings_deduplicated: number;
  findings_below_risk_floor: number;
  workflows_created: number;
  approvals_created: number;
  workflows_failed: number;
  llm_used: boolean;
  degraded_reasons: string[];
}

export interface ThreatFeed {
  id: string;
  name: string;
  provider: string;
  enabled: boolean;
  source?: string;
  status: string;
  last_sync: string | null;
  indicators: number | null;
  error: string | null;
  error_code?: string | null;
}

export interface ThreatFeedStatus {
  mode: "baseline" | "external";
  status: string; // not_configured | healthy | degraded | error
  reason: string | null;
  feeds: ThreatFeed[];
  baseline: { active: boolean; indicators: number; vulnerabilities: number; mitre_techniques: number };
  last_sync: string | null;
}

export interface ThreatFeedSyncResult {
  ok: boolean;
  indicators_loaded: number;
  vulnerabilities_loaded: number;
  skipped: { file: string; reason: string }[];
  error: string | null;
  error_code: string | null;
  duration_ms: number;
  last_sync: string | null;
  provider: string;
}

export interface ThreatFeedTestResult {
  success: boolean;
  provider?: string;
  status: string;
  latency_ms?: number | null;
  error_code?: string | null;
  error?: string | null;
}

export interface GraphNode {
  id: string;
  type: string;
  label: string;
  severity?: string | null;
  risk_score?: number | null;
  role?: string | null;
  status?: string | null;
  [k: string]: unknown;
}
export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
}
export interface SecurityGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  counts: { nodes: number; edges: number; findings_capped: boolean };
}
export interface AttackPath {
  entry_point: { type: string; id: string; title: string; severity: string };
  path: { type: string; label: string; role?: string; severity?: string }[];
  affected_asset: { type: string; label: string; role?: string };
  risk: string;
  recommended_control: string;
  basis: string;
}
export interface AttackPaths {
  paths: AttackPath[];
  count: number;
  note: string;
}
export interface NodeRisk {
  node: string;
  finding_count?: number;
  severity_breakdown?: Record<string, number>;
  worst_severity?: string | null;
  max_risk_score?: number;
  top_findings?: { id: string; severity: string; title: string; risk_score: number }[];
  reason?: string;
}

export interface ScanAgentExecution {
  agent: string;
  status: string;
  findings: number;
  error: string | null;
}

export interface ScanFinding {
  id: string;
  severity: string;
  title: string;
  finding_type: string;
  asset_path: string | null;
  remediation_status: string;
  device_id: string | null;
  agent_type: string;
}

export interface ScanDetail {
  scan_id: string;
  agent_type: string;
  scan_type: string;
  status: string;
  started_at: string | null;
  completed_at: string | null;
  duration_seconds: number | null;
  requested_by: { id: string; email: string; name: string | null } | null;
  target:
    | { kind: "device"; device_id: string; device_hostname: string | null }
    | { kind: "organization"; organization_id: string };
  error_message: string | null;
  correlation_id: string | null;
  summary: {
    findings_count: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    approvals_pending: number;
    findings_linked: number;
  };
  agents: ScanAgentExecution[];
  findings: ScanFinding[];
  config: Record<string, unknown>;
}

export interface AgentInfo {
  status: string;
  is_healthy: boolean;
  is_available: boolean;
  load: number;
  registered_at: string;
  last_heartbeat_at: string | null;
  metrics: {
    tasks_started: number;
    tasks_completed: number;
    tasks_failed: number;
    total_findings: number;
    avg_duration_ms: number;
    error_count: number;
  };
}

export interface ExecutiveDashboard {
  generated_at: string;
  posture: {
    open_findings: number;
    unresolved_critical_and_high: number;
    average_risk_score: number;
    highest_risk_score: number;
    pending_decisions: number;
  };
  findings_by_severity: Record<string, number>;
  findings_by_status: Record<string, number>;
  findings_by_type: { type: string; count: number }[];
  decisions: { approved: number; rejected: number; pending: number; expired: number };
  trend: { days: number; points: { date: string; count: number }[] };
  top_risks: {
    id: string;
    title: string;
    severity: Severity;
    risk_score: number;
    finding_type: string;
    asset_path: string | null;
    occurrence_count: number;
  }[];
  coverage: { total_scans: number; last_scan_at: string | null };
}

export interface SocDashboard {
  generated_at: string;
  queue: {
    by_risk: Record<string, number>;
    total_pending: number;
    oldest_pending_hours: number | null;
  };
  activity: {
    findings_last_24h: number;
    agents_registered: number;
    agents_unhealthy: number;
  };
  recent_findings: {
    id: string;
    title: string;
    severity: Severity;
    finding_type: string;
    risk_score: number;
    remediation_status: string;
    asset_path: string | null;
    created_at: string | null;
  }[];
  recent_scans: {
    id: string;
    agent_type: string;
    scan_type: string;
    status: string;
    findings_count: number;
    critical_count: number;
    high_count: number;
    duration_seconds: number | null;
    started_at: string | null;
  }[];
  agents: {
    agent_type: string;
    healthy: boolean;
    status: string;
    findings_produced: number;
    failures: number;
  }[];
}

export interface AgentsResponse {
  agents: Record<string, AgentInfo[]>;
  stats: {
    registered_agent_types: string[];
    active_tasks: number;
    max_parallel: number;
  };
}

// ---------------------------------------------------------------------------
// Platform operations
//
// What the system itself is doing, costing, and whether its detectors still
// work. Kept separate from the security domain types above: these describe
// AI-ESO, not the estate it protects.
// ---------------------------------------------------------------------------

export interface BudgetStatus {
  has_budget: boolean;
  period: "daily" | "weekly" | "monthly";
  operation: string | null;
  spent_usd: number;
  limit_usd: number;
  /** When false the budget alerts but never refuses a call. */
  enforced: boolean;
  utilization: number;
  over_budget: boolean;
  alerting: boolean;
  resets_at: string | null;
}

export interface CostSummary {
  organization_id: string;
  window_days?: number;
  period?: string;
  period_start: string;
  period_end: string | null;
  calls: number;
  cost_usd: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  /**
   * The share of `cost_usd` derived from fallback rates rather than published
   * ones. Shown alongside the total so nobody bills from a guess.
   */
  estimated_portion_usd: number;
  by_operation: { operation: string; calls: number; cost_usd: number; tokens: number }[];
  by_model: { model: string; calls: number; cost_usd: number }[];
  budget: BudgetStatus;
}

export interface CostBudgetRecord {
  id: string;
  period: string;
  operation: string | null;
  limit_usd: number;
  enforced: boolean;
  alert_threshold_ratio: number;
  is_active: boolean;
  notes: string | null;
}

export interface ProcessCostTotals {
  process: {
    calls: number;
    total_tokens: number;
    cost_usd: number;
    errors: number;
    /** Non-zero means the ledger is incomplete and cannot say so itself. */
    pending_persistence: number;
    dropped_unpersisted: number;
    by_operation: Record<string, { calls: number; cost_usd: number; errors: number }>;
  };
  priced_models: string[];
}

export interface EvaluationCaseResult {
  case: string;
  agent_type: string;
  category: string | null;
  status: "passed" | "failed" | "errored" | "skipped";
  expected: number;
  detected: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  duration_ms: number;
  missed: string[];
  unexpected: string[];
  error: string | null;
}

export interface EvaluationRunSummary {
  id: string;
  suite: string;
  status: string;
  overall_score: number;
  /** Reported separately because they fail in opposite directions. */
  precision: number;
  recall: number;
  f1_score: number;
  severity_accuracy: number;
  total_cases: number;
  passed_cases: number;
  failed_cases: number;
  errored_cases: number;
  passed_threshold: boolean;
  is_regression: boolean;
  previous_score: number | null;
  duration_ms: number;
  p95_case_duration_ms: number;
  created_at: string | null;
}

export interface EvaluationRunDetail extends EvaluationRunSummary {
  agent_type: string | null;
  threshold: number;
  environment: Record<string, string> | null;
  failure_reason: string | null;
  cases: EvaluationCaseResult[];
}

export interface EvaluationSuite {
  suite: string;
  cases: number;
  agents: string[];
  categories: string[];
}

export interface MFAStatus {
  enrolled: boolean;
  confirmed: boolean;
  required: boolean;
  method: string | null;
  enrolled_at: string | null;
  last_used_at: string | null;
  backup_codes_remaining: number;
  locked_until: string | null;
}

export interface MFAEnrollment {
  secret: string;
  provisioning_uri: string;
  issuer: string;
  account_name: string;
  digits: number;
  period_seconds: number;
  next_step: string;
}

export interface SessionMemoryEntry {
  id: string;
  kind: "summary" | "fact" | "entity" | "decision";
  memory_key: string | null;
  content: string;
  importance: number;
  is_pinned: boolean;
  token_estimate: number;
  source: string;
  expires_at: string | null;
}

export interface WorkingContext {
  session_id: string;
  summary: string | null;
  memories: {
    kind: string;
    content: string;
    memory_key: string | null;
    importance: number;
    is_pinned: boolean;
    token_estimate: number;
  }[];
  transcript_turns: number;
  token_estimate: number;
  budget_tokens: number;
  /**
   * True when context did not fit the budget. Surfaced because an assistant
   * answering from a trimmed context does so just as confidently as from a
   * complete one.
   */
  truncated: boolean;
  dropped_memories: number;
  dropped_turns: number;
}

export interface ObservabilityHealth {
  status: "ok" | "degraded";
  timestamp: string;
  layers: {
    metrics: { enabled: boolean };
    cost_tracking: {
      enabled: boolean;
      pending_persistence: number;
      dropped_unpersisted: number;
    };
    edge: { enabled: boolean; rate_limit_backend: string; rate_limit_degraded: boolean };
    memory: { enabled: boolean };
    evaluation: { enabled: boolean };
  };
}

// ---------------------------------------------------------------------------
// Management plane and live monitoring
//
// The fleet AI-ESO manages, and the stream that keeps a console current.
// ---------------------------------------------------------------------------

export interface ManagedDevice {
  id: string;
  hostname: string;
  os_type: string;
  agent_version: string | null;
  agent_status: string;
  /** Derived from the last heartbeat, not from the status column alone. */
  is_online: boolean;
  is_isolated: boolean;
  risk_score: number;
  security_score: number;
  last_seen_at: string | null;
}

export interface DeviceHeartbeatRecord {
  reported_at: string;
  agent_status: string;
  agent_version: string | null;
  cpu_percent: number | null;
  memory_percent: number | null;
  disk_percent: number | null;
  security_score: number | null;
  threat_level: string | null;
  compliance_score: number | null;
  quantum_readiness: number | null;
  defender_enabled: boolean | null;
  firewall_enabled: boolean | null;
  encryption_enabled: boolean | null;
  open_findings: number;
  pending_approvals: number;
  running_agents: string[];
  /** Queued while the management plane was unreachable — not a live spike. */
  is_backfilled: boolean;
}

export interface EndpointEventRecord {
  id: string;
  device_id: string;
  event_type: string;
  severity: Severity;
  title: string;
  /** Repeats collapse into one row; this is how many times it was seen. */
  occurrence_count: number;
  first_seen_at: string;
  last_seen_at: string;
  finding_id: string | null;
  acknowledged: boolean;
}

export interface ManagedDeviceDetail extends ManagedDevice {
  os_version: string | null;
  os_build: string | null;
  ip_address: string | null;
  location: string | null;
  department: string | null;
  groups: string[];
  first_enrolled_at: string | null;
  latest_heartbeat: DeviceHeartbeatRecord | null;
  recent_events: EndpointEventRecord[];
}

export interface FleetSummary {
  organization_id: string;
  total_devices: number;
  online: number;
  offline: number;
  isolated: number;
  at_risk: number;
  critical: number;
  active_scans: number;
  pending_approvals: number;
  open_findings: number;
  average_security_score: number | null;
  queue_depth: Record<string, number>;
}

export interface DeviceGroup {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  priority: number;
  is_active: boolean;
  device_count: number;
}

export interface EnrollmentTokenRecord {
  id: string;
  label: string;
  /** The prefix only — enough to identify which token to revoke, not to use one. */
  prefix: string;
  max_uses: number;
  use_count: number;
  expires_at: string | null;
  revoked: boolean;
  last_used_at: string | null;
  device_group_id: string | null;
}

export interface IssuedEnrollmentToken {
  token: string;
  token_id: string;
  label: string;
  prefix: string;
  expires_at: string;
  max_uses: number;
  warning: string;
}

export interface EndpointOperationSpec {
  operation: string;
  summary: string;
  /** True operations cannot be dispatched without a granted approval. */
  changes_state: boolean;
  requires_approval: boolean;
  minimum_role: string;
  required_permission: string;
  execution_timeout_seconds: number;
  queue_ttl_seconds: number;
  allowed_while_isolated: boolean;
  agent_types: string[];
  parameters: {
    name: string;
    type: string;
    required: boolean;
    default: unknown;
    choices: unknown[] | null;
    description: string;
  }[];
}

export interface EndpointTaskRecord {
  id: string;
  device_id: string;
  operation: string;
  status:
    | "queued"
    | "dispatched"
    | "accepted"
    | "running"
    | "completed"
    | "failed"
    | "cancelled"
    | "expired";
  priority: number;
  requires_approval: boolean;
  approval_request_id: string | null;
  attempt: number;
  created_at: string | null;
  dispatched_at: string | null;
  completed_at: string | null;
  error: string | null;
  scan_id: string | null;
}

export interface DispatchResult {
  operation: string;
  queued: number;
  /** Devices left out, with the reason — an isolated laptop, say. */
  skipped: number;
  task_ids: string[];
  skipped_reasons: Record<string, string>;
}

export interface MonitoringSnapshot {
  summary: Omit<FleetSummary, "organization_id">;
  devices: ManagedDevice[];
  device_total: number;
  recent_alerts: {
    id: string;
    device_id: string;
    event_type: string;
    severity: Severity;
    title: string;
    occurrence_count: number;
    last_seen_at: string | null;
  }[];
  stream: {
    connected_subscribers: number;
    idle_ping_seconds: number;
    max_connection_seconds: number;
  };
}

/** One frame on the live stream. */
export interface MonitoringFrame {
  topic: string;
  severity: Severity | "informational";
  device_id: string | null;
  correlation_id: string | null;
  occurred_at: string;
  payload: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Knowledge base (RAG)
// ---------------------------------------------------------------------------

export interface KnowledgeDocumentRecord {
  id: string;
  title: string;
  source: string;
  document_type: "policy" | "procedure" | "standard" | "runbook" | "advisory" | "reference";
  version: string | null;
  owner: string | null;
  chunk_count: number;
  review_due: string | null;
  tags: string[];
}

export interface KnowledgeCitation {
  document_id: string;
  chunk_id: string;
  title: string;
  source: string;
  section: string | null;
  excerpt: string;
  score: number;
  version: string | null;
  effective_from: string | null;
  /** Past its review date. Still returned — it is usually still operative. */
  is_stale: boolean;
}

export interface KnowledgeSearchResult {
  query: string;
  citations: KnowledgeCitation[];
  token_estimate: number;
  /**
   * True when nothing cleared the relevance floor. Ranking always returns
   * something, so this is how a caller tells "here is the answer" from "the
   * corpus does not contain this" — answering from a weak hit is the failure
   * retrieval exists to prevent.
   */
  is_empty: boolean;
  used_dense: boolean;
  considered: number;
}

export interface KnowledgeStats {
  documents: number;
  passages: number;
  index: {
    passages: number;
    distinct_terms: number;
    average_passage_tokens: number;
    /** The in-memory index has a real ceiling; this warns before it is hit. */
    approaching_scale_limit: boolean;
  };
  dense_retrieval: boolean;
  embedding_model: string | null;
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

export type ReportType =
  | "executive_summary"
  | "security"
  | "compliance"
  | "remediation"
  | "endpoint_health"
  | "threat";

export interface ReportFormatInfo {
  format: string;
  content_type?: string;
  supported: boolean;
  /** True for PDF and XLSX, which must be fetched as a blob, not as text. */
  binary?: boolean;
  /** Present on unsupported formats — the dependency it would require. */
  reason?: string;
}

export interface ReportSection {
  title: string;
  narrative: string;
  metrics: Record<string, unknown>;
  columns: string[];
  rows: unknown[][];
}

export interface ReportDocumentPayload {
  report_id?: string;
  title: string;
  report_type: ReportType;
  organization: string;
  generated_at: string;
  period: { start: string | null; end: string | null; label: string };
  summary: string;
  /**
   * Whether the prose came from a model. Every figure in `sections` is
   * computed from recorded data either way — the model is never asked what the
   * numbers are.
   */
  ai_generated_summary: boolean;
  model_used: string | null;
  caveats: string[];
  sections: ReportSection[];
}

export interface ReportRecord {
  id: string;
  report_type: ReportType;
  title: string;
  status: string;
  period_start: string | null;
  period_end: string | null;
  model_used: string | null;
  created_at: string | null;
}

// ---------------------------------------------------------------------------
// Secure vault
//
// Note what is absent: no type in this section carries a secret's value except
// `RevealedSecret`, which is produced by exactly one call and is never stored.
// The listing type structurally cannot hold a plaintext, matching the server's
// `SecretMetadata`.
// ---------------------------------------------------------------------------

export interface SecretMetadata {
  id: string;
  name: string;
  secret_type: string;
  description: string | null;
  version: number;
  key_version: number;
  plaintext_bytes: number;
  content_hash: string;
  is_active: boolean;
  last_rotated_at: string | null;
  expires_at: string | null;
  last_accessed_at: string | null;
  access_count: number;
  rotate_after_days: number | null;
  is_overdue_for_rotation: boolean;
  /** Empty means administrator or above — the restrictive default. */
  allowed_roles: string[];
  tags: string[];
}

export interface RevealedSecret {
  name: string;
  value: string;
  /** Always true. Restated so the UI can tell the reader their read was recorded. */
  access_logged: boolean;
  mfa_verified: boolean;
}

export interface VaultAccessLogEntry {
  id: string;
  secret_name: string;
  action: string;
  outcome: "success" | "denied" | "not_found" | string;
  denial_reason: string | null;
  actor_id: string | null;
  actor_role: string | null;
  actor_type: string;
  purpose: string | null;
  ip_address: string | null;
  correlation_id: string | null;
  at: string | null;
}

export interface VaultStats {
  organization_id: string;
  secrets: number;
  overdue_for_rotation: number;
  protected_documents: number;
  denied_accesses: number;
  key_version: number | null;
  key_algorithm: string | null;
  /** Secrets still wrapped by an older key. A partial rotation is normal. */
  stale_key_versions: number;
  pqc_available: boolean;
  key_provider: string;
}

export interface ProtectedDocumentResult {
  document_id: string;
  filename: string;
  classification: string;
  /** Returned exactly once. There is no endpoint that can hand it back. */
  recovery_id: string;
  document_hash: string;
  size_bytes: number;
  detected_categories: string[];
  warning: string;
}

export interface RecoveredDocument {
  document_id: string;
  filename: string;
  content_type: string | null;
  classification: string;
  content_base64: string;
  size_bytes: number;
  recovered_count: number;
}

// ---------------------------------------------------------------------------
// Notification
// ---------------------------------------------------------------------------

export interface NotificationRecord {
  id: string;
  severity: Severity | string;
  category: string;
  title: string;
  body: string;
  link_path: string | null;
  /** Repeats are folded into one row with a count rather than resent. */
  occurrence_count: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  finding_id: string | null;
  device_id: string | null;
  correlation_id: string | null;
}

export interface NotificationChannelRecord {
  id: string;
  name: string;
  channel_type: string;
  /** Holds no credentials by construction — creation refuses them. */
  config: Record<string, unknown>;
  credential_secret_name: string | null;
  is_enabled: boolean;
  minimum_severity: string;
  consecutive_failures: number;
  last_success_at: string | null;
  last_error: string | null;
  /** Set when ten consecutive failures switched the channel off. */
  auto_disabled: boolean;
}

export interface NotificationDeliveryRecord {
  id: string;
  channel_id: string;
  status: string;
  attempt: number;
  error: string | null;
  sent_at: string | null;
  next_retry_at: string | null;
  latency_ms: number;
}

export interface ChannelTypeInfo {
  type: string;
  description?: string;
  required_config?: string[];
  [key: string]: unknown;
}

// --- Alert intelligence (read/analysis over real notifications) ---

export interface AlertMember {
  id: string;
  severity: string;
  category: string;
  title: string;
  occurrence_count: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  acknowledged: boolean;
  finding_id: string | null;
  device_id: string | null;
  link_path: string | null;
}

export interface CorrelatedEvent {
  group_id: string;
  correlation_type: "correlation_id" | "finding" | "device";
  correlation_value: string;
  member_count: number;
  severity: string;
  categories: string[];
  total_occurrences: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  acknowledged_count: number;
  status: string;
  title: string;
  members: AlertMember[];
}

export interface CorrelatedAlerts {
  organization_id: string;
  window_days: number;
  correlated_events: CorrelatedEvent[];
  correlated_count: number;
  ungrouped_count: number;
  alerts_reviewed: number;
  note: string;
}

export interface AlertTriageNextAction {
  action: string;
  label: string;
  path: string | null;
}

export interface AlertTriage {
  alert_id: string;
  severity: string;
  confidence: number | null;
  why_triggered: { value: string; source: string };
  affected_asset: { value: string | null; source: string; path?: string };
  evidence: { occurrences: number; first_seen_at: string | null; last_seen_at: string | null; body: string; source: string };
  linked_finding: { value: string | null; source?: string; path?: string };
  related_alerts: AlertMember[];
  related_count: number;
  acknowledged: boolean;
  suppressed: boolean;
  next_action: AlertTriageNextAction;
  correlation_id: string | null;
}

export interface AlertMetrics {
  organization_id: string;
  window_days: number;
  alerts_created: number;
  by_severity: Record<string, number>;
  unacknowledged: number;
  suppressed_active: number;
  deduplicated_alerts: number;
  total_occurrences: number;
  noise_reduced: number;
  failed_deliveries: number;
  mean_time_to_acknowledge: number | null;
  false_positive_rate: number | null;
  unavailable_metrics: string[];
}

export interface AlertHealth {
  organization_id: string;
  event_ingestion: { published: number | null; failed: number | null; dead_letters: number | null; topics: number | null; source: string };
  delivery: { channels: number; enabled_channels: number; auto_disabled_channels: number; failed_deliveries: number; covers_critical: boolean };
  unacknowledged: number;
}

export interface NotificationChannelDiagnostic {
  id: string;
  name: string;
  provider: string;
  status: "CONNECTED" | "ERROR" | "DISABLED" | "DEAD_LETTER";
  credential_configured: boolean;
  minimum_severity: string;
  consecutive_failures: number;
  last_success_at: string | null;
  last_error: string | null;
  retry_queue_depth: number;
}

export interface NotificationDiagnostics {
  organization_id: string;
  window_days: number;
  dashboard: {
    notifications_today: number;
    queued: number;
    sent: number;
    retrying: number;
    failed: number;
    suppressed: number;
    skipped: number;
    dead_letter_channels: number;
    suppressed_active: number;
    delivered: number | null;
    read: number | null;
    escalated: number | null;
  };
  unavailable_metrics: string[];
  not_available_features: string[];
  channels: NotificationChannelDiagnostic[];
  channel_type_coverage: { channel_type: string; status: "CONNECTED" | "NOT_CONFIGURED"; requires_credential: boolean }[];
  dead_letter_channels: { name: string; channel_type: string; disabled_at: string | null; last_error: string | null; consecutive_failures: number }[];
  note: string;
}

export interface NotificationStats {
  organization_id: string;
  channels: number;
  enabled_channels: number;
  auto_disabled_channels: number;
  unacknowledged: number;
  failed_deliveries: number;
  available_channel_types: ChannelTypeInfo[];
  /**
   * Whether a critical alert would actually reach anyone. An organization with
   * four channels, all auto-disabled, looks configured and notifies nobody.
   */
  covers_critical: boolean;
}

export interface ChannelTestResult {
  channel_id: string;
  channel_name: string;
  dispatch: {
    notification_id: string;
    created: boolean;
    suppressed: boolean;
    delivered: number;
    failed: number;
    skipped: number;
    errors: string[];
  };
  channel_last_error: string | null;
  channel_consecutive_failures: number;
  channel_last_success_at: string | null;
}

export interface DeliveryHistoryEntry {
  id: string;
  timestamp: string | null;
  event: string;
  category: string;
  severity: string;
  channel_id: string;
  channel_name: string | null;
  channel_type: string | null;
  status: string;
  provider_message_id: string | null;
  correlation_id: string | null;
  retry_count: number;
  error: string | null;
  sent_at: string | null;
  next_retry_at: string | null;
  latency_ms: number;
}

export interface DeliveryHistory {
  organization_id: string;
  count: number;
  deliveries: DeliveryHistoryEntry[];
}

export interface PushConfig {
  configured: boolean;
  web_config: {
    projectId: string;
    apiKey: string;
    messagingSenderId: string;
    appId: string;
    vapidKey: string;
  } | null;
}

export interface PushDevice {
  id: string;
  platform: string;
  label: string | null;
  is_enabled: boolean;
  token_suffix: string;
  last_active_at: string | null;
  registered_at: string | null;
}

export interface PushDevices {
  organization_id: string;
  count: number;
  devices: PushDevice[];
}

// ---------------------------------------------------------------------------
// Investigations — multi-agent orchestration
//
// The front half of the platform's lifecycle: many agents against one incident,
// producing correlated findings. What happens to each finding afterwards is the
// approval workflow, which these types deliberately do not duplicate.
// ---------------------------------------------------------------------------

export type InvestigationStage =
  | "created"
  | "planning"
  | "queued"
  | "investigating"
  | "correlating"
  | "assessing_risk"
  | "explaining"
  | "recommending"
  | "completed"
  | "failed"
  | "cancelled"
  | "escalated";

export interface InvestigationPlaybook {
  investigation_type: string;
  summary: string;
  /** Exactly which agents this playbook will run. Shown before starting one. */
  agents: string[];
  task_count: number;
}

export interface InvestigationTaskRecord {
  task_key: string;
  agent_type: string;
  status: "pending" | "running" | "succeeded" | "failed" | "skipped" | "cancelled" | "timed_out";
  depends_on: string[];
  optional: boolean;
  attempt: number;
  max_attempts: number;
  findings_count: number;
  severity_counts: Record<string, number>;
  duration_ms: number;
  error: string | null;
  /** Why it did not run — a failed required dependency, or a cancellation. */
  skip_reason: string | null;
  finished_at: string | null;
}

export interface InvestigationTimelineEntry {
  from_stage: string | null;
  to_stage: string;
  note: string | null;
  duration_ms: number;
  at: string | null;
}

export interface InvestigationRecommendation {
  priority: string;
  action: string;
  rationale: string;
  evidence: string[];
}

export interface InvestigationSummary {
  id: string;
  organization_id: string;
  investigation_type: string;
  stage: InvestigationStage;
  is_terminal: boolean;
  title: string;
  summary: string | null;
  device_id: string | null;
  scan_id: string | null;
  findings_total: number;
  findings_persisted: number;
  approvals_raised: number;
  highest_severity: string | null;
  risk_score: number;
  /** Indicators reported independently by more than one agent. */
  correlation_count: number;
  explanation: string | null;
  /**
   * Whether the prose was rewritten by a model. Every figure above is computed
   * from agent output either way — the model is never asked what was found.
   */
  explanation_ai_generated: boolean;
  recommendations: InvestigationRecommendation[];
  error: string | null;
  cancelled_reason: string | null;
  escalation_reason: string | null;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number;
  created_at: string | null;
  correlation_id: string | null;
}

export interface InvestigationPlanTask {
  key: string;
  agent_type: string;
  depends_on: string[];
  optional_dependencies: string[];
  optional: boolean;
  timeout_seconds: number;
  max_attempts: number;
  description: string;
}

export interface InvestigationPlanPayload {
  investigation_type: string;
  summary: string;
  tasks: InvestigationPlanTask[];
  /** Dependency levels. Everything in one level runs concurrently. */
  levels: string[][];
}

export interface InvestigationDetail extends InvestigationSummary {
  plan: InvestigationPlanPayload;
  parameters: Record<string, unknown>;
  running_here: boolean;
  tasks: InvestigationTaskRecord[];
  timeline: InvestigationTimelineEntry[];
}

export interface InvestigationStats {
  organization_id: string;
  total: number;
  by_stage: Record<string, number>;
  active: number;
  running_in_this_process: number;
}

// ---------------------------------------------------------------------------
// A2A — the agent-to-agent fabric
//
// Discovery cards and the task ledger. These mirror the backend `/a2a`
// endpoints exactly; a privileged capability is never present in a card,
// because the backend never advertises one — the human approval workflow is
// the only path for state-changing actions.
// ---------------------------------------------------------------------------

export interface A2AAgentCard {
  agent_id: string;
  name: string;
  version: string;
  description: string;
  capabilities: string[];
  task_types: string[];
  input_types: string[];
  output_types: string[];
  authentication_required: boolean;
  required_permission: string;
  healthy: boolean;
  status: string;
}

export interface A2AAgentsSummary {
  count: number;
  healthy: number;
  agents: A2AAgentCard[];
}

export interface A2ATaskSummary {
  task_id: string;
  correlation_id: string;
  sender_agent: string;
  recipient_agent: string;
  task_type: string;
  status: string;
  findings_count: number;
  error_code: string | null;
  created_at: string | null;
}

export interface A2ATasksResponse {
  organization_id: string;
  count: number;
  tasks: A2ATaskSummary[];
}

export interface A2ATaskTimelineEntry {
  event: string;
  detail: string | null;
  at: string | null;
}

export interface A2ATaskDetail {
  task_id: string;
  correlation_id: string;
  parent_task_id: string | null;
  sender_agent: string;
  recipient_agent: string;
  task_type: string;
  status: string;
  requested_capabilities: string[];
  findings_count: number;
  error: { code: string | null; message: string | null } | null;
  created_at: string | null;
  timeline: A2ATaskTimelineEntry[];
}

// ---------------------------------------------------------------------------
// Security Copilot (the backend Security Assistant)
//
// The browser never talks to Groq. It calls the AI-ESO backend, which runs the
// purify → intent → allowlisted-lookup → LLM → persist → audit pipeline and
// returns text plus the citations and tool calls that produced it. The model
// has no authority: `can_execute_remediation` is always false, and a reply
// carries `llm_used`/`degraded_reason` so the UI can be honest about whether a
// model was even involved.
// ---------------------------------------------------------------------------

export interface AssistantCitation {
  source_type: string;
  source_id: string | null;
  label: string;
}

export interface AssistantToolCall {
  tool: string;
  succeeded: boolean;
  result_count: number;
  latency_ms?: number;
}

export interface AssistantReply {
  session_id: string;
  message_id: string;
  content: string;
  mode: string;
  blocked: boolean;
  llm_used: boolean;
  degraded_reason: string | null;
  citations: AssistantCitation[];
  tools_used: AssistantToolCall[];
}

export interface AssistantMessage {
  id: string;
  role: string;
  content: string;
  mode: string;
  llm_used: boolean;
  degraded_reason: string | null;
  created_at: string;
  citations: AssistantCitation[];
  tools_used: AssistantToolCall[];
}

export interface AssistantCapabilities {
  role: string;
  can_execute_remediation: boolean;
  tools: { name: string; description: string }[];
  suggested_questions: string[];
}

// ---------------------------------------------------------------------------
// Cloud provider readiness
//
// A local, network-free probe of whether AWS/Azure can be scanned. An
// unconfigured provider is reported as not ready with a reason — never as a
// clean posture. No cloud account is contacted to produce this.
// ---------------------------------------------------------------------------

export interface CloudProviderStatus {
  provider: string;
  sdk_installed: boolean;
  credentials_present: boolean;
  ready: boolean;
  reason: string;
}

export interface CloudProvidersResponse {
  providers: CloudProviderStatus[];
  ready_count: number;
  note: string;
}

// ---------------------------------------------------------------------------
// Repository scan
//
// The result of uploading a source archive to the DevSecOps (github) agent. It
// is the standard scan-pipeline result plus a `repository` block describing the
// archive that was extracted and scanned. There is no repository entity — the
// extracted tree is scratch space, deleted after the scan.
// ---------------------------------------------------------------------------

export interface RepositoryScanResult {
  scan_id: string;
  findings_ingested: number;
  findings_failed: number;
  findings_deduplicated: number;
  findings_below_risk_floor: number;
  workflows_created: number;
  approvals_created: number;
  workflows_failed: number;
  llm_used: boolean;
  degraded_reasons: string[];
  finding_ids: string[];
  repository: {
    name: string;
    file_count: number;
    total_bytes: number;
    scan_type: string;
    /** Present for URL scans. */
    owner?: string;
    provider?: string;
    ref?: string | null;
  };
}

// ---------------------------------------------------------------------------
// Incidents
//
// Not a stored entity: an incident is findings/approvals/audit/investigation
// records reconstructed into one temporal cluster on each request. Grouping is
// by time, not proven causation — the backend says so, and the UI repeats it.
// There is no stable id, so incidents are not deep-linkable.
// ---------------------------------------------------------------------------

export interface IncidentTimelineEntry {
  at: string;
  kind: "finding" | "approval" | "audit" | "investigation" | string;
  summary: string;
  severity: string;
  reference: string | null;
  actor: string | null;
}

export interface IncidentCluster {
  started_at: string;
  ended_at: string;
  finding_count: number;
  risk_score: number;
  highest_severity: string;
  assets: string[];
  techniques: string[];
  contained: boolean;
  contained_at: string | null;
  containment_action: string | null;
  dwell_time_hours: number;
  timeline: IncidentTimelineEntry[];
}

export interface IncidentsResponse {
  organization_id: string;
  window_days: number;
  incident_count: number;
  uncontained: number;
  incidents: IncidentCluster[];
  note: string;
}

// The incident-response agent's cross-incident analysis: patterns that only
// exist across incidents (what is still uncontained, which techniques recur,
// how long containment actually takes). Read-only — it reasons over records and
// executes nothing.
export interface IncidentReviewFinding {
  finding_type: string;
  severity: string;
  title: string;
  description: string;
  asset_path: string | null;
  confidence_score: number;
  tags: string[];
}

export interface IncidentReviewResult {
  organization_id: string;
  window_days: number;
  incidents_reviewed: number;
  findings_count: number;
  findings: IncidentReviewFinding[];
}

// ---------------------------------------------------------------------------
// Settings Center
//
// Every value here is real backend state. Secrets are only ever reported
// masked — the API key and database password are never carried in these types.
// ---------------------------------------------------------------------------

export interface GeneralSettings {
  application: {
    name: string;
    version: string;
    environment: string;
    debug: boolean;
    api_prefix: string;
  };
  current_user: { email: string; role: string };
  runtime: {
    python_version: string;
    python_full: string;
    platform: string;
    system: string;
  };
}

export interface SettingsStatus {
  status: string;
  checks: Record<string, string>;
  agent_count: number;
  timestamp: string;
}

export interface AISettings {
  provider: string;
  api_key: {
    configured: boolean;
    masked: string;
    source: "stored" | "environment" | "none" | string;
    editable: boolean;
    last_updated?: string | null;
  };
  model: string;
  temperature: number;
  max_tokens: number;
  classification: Record<string, string>;
}

export interface AISettingsUpdate {
  /** A new Groq API key. Sent only on an explicit change; never stored client-side. */
  groq_api_key?: string;
  groq_model?: string;
  groq_temperature?: number;
  groq_max_tokens?: number;
}

export interface AIConnectionTest {
  status: "connected" | "failed";
  model?: string;
  latency_ms?: number;
  timestamp?: string;
  reason?: string;
  detail: string;
}

export interface DatabaseStatus {
  driver: string;
  host: string | null;
  port: number | null;
  database: string | null;
  masked_url: string;
  pool_size: number;
  max_overflow: number;
  connect_timeout_seconds: number;
  pool_timeout_seconds: number;
  connected: boolean;
  latency_ms: number | null;
  migration_revision: string | null;
  change_requires_restart: boolean;
}

export interface DatabaseTest {
  status: "connected" | "failed";
  latency_ms?: number;
  server_version?: string | null;
  migration_revision?: string | null;
  reason?: string;
  detail?: string;
}

export interface SecuritySettings {
  mfa: { enabled: boolean; issuer: string; required_roles: string[]; classification: string };
  session: {
    access_token_expire_minutes: number;
    refresh_token_expire_days: number;
    classification: string;
  };
  edge: {
    enabled: boolean;
    rate_limit_read_per_minute: number;
    rate_limit_mutation_per_minute: number;
    rate_limit_auth_per_minute: number;
    trusted_hosts_count: number;
    ip_allowlist_count: number;
    ip_denylist_count: number;
    max_body_bytes: number;
    max_upload_bytes: number;
    hsts_enabled: boolean;
    classification: string;
  };
  prompt_purify: {
    enabled: boolean;
    block_on_injection: boolean;
    use_llm_verification: boolean;
    classification: string;
  };
  approval: {
    approval_timeout_hours: number;
    min_severity: string;
    min_risk_score: number;
    auto_remediate: boolean;
    auto_remediate_is_high_risk: boolean;
    classification: string;
  };
  audit: { retention_days: number; log_level: string; classification: string };
}

export interface AgentSettingsEntry {
  agent_type: string;
  instances: number;
  healthy: number;
  status: string;
  last_heartbeat_at: string | null;
}

export interface AgentSettings {
  agents: AgentSettingsEntry[];
  agent_count: number;
  supervisor: {
    max_parallel: number;
    task_timeout_seconds: number;
    health_check_interval: number;
  };
}

export interface RealtimeSettings {
  websocket: { heartbeat_interval_seconds: number; classification: string };
  monitoring: { enabled: boolean; max_connection_seconds: number; classification: string };
  management: { enabled: boolean; heartbeat_interval_seconds: number; classification: string };
}

export interface DiagnosticCheck {
  name: string;
  state: "pass" | "warn" | "fail" | "not_configured";
  detail: string;
}

export interface Diagnostics {
  overall: string;
  summary: { pass: number; warn: number; fail: number; not_configured: number };
  checks: DiagnosticCheck[];
  timestamp: string;
}

export interface SettingsHistoryEntry {
  id: string;
  action: string;
  description: string;
  changed_by: string | null;
  outcome: string;
  before_state: Record<string, unknown> | null;
  after_state: Record<string, unknown> | null;
  correlation_id: string | null;
  timestamp: string | null;
}

export interface SettingsHistory {
  entries: SettingsHistoryEntry[];
  count: number;
}

// The read-only investigation the Copilot can start from a question. The
// playbook is chosen deterministically server-side; the assistant cannot pick
// a remediation path, and a query that asks for an action is refused (422).
export interface AssistantInvestigation {
  id: string;
  investigation_type: string;
  stage: string;
  organization_id: string;
  title: string;
  device_id: string | null;
  started: boolean;
  correlation_id: string | null;
  note: string;
}

// ---------------------------------------------------------------------------
// Quantum-Safe Secure Share
//
// Metadata only — the frontend never receives an encryption key or the raw
// share secret (except the secret returned exactly once at share creation).
// ---------------------------------------------------------------------------

export interface SecureFileRecord {
  id: string;
  original_filename: string;
  content_type: string;
  size_bytes: number;
  classification: string;
  status: string;
  crypto_algorithm: string | null;
  created_at: string | null;
}

export interface SecureShareRecord {
  id: string;
  secure_file_id: string;
  recipient_email: string;
  share_reference: string;
  status: string;
  expires_at: string | null;
  max_downloads: number;
  downloads_used: number;
  revoked_at: string | null;
}

export interface SecureUploadResult extends SecureFileRecord {
  malware_scan: { status: string; detail: string };
  blocked: boolean;
}

export interface CreateShareResult extends SecureShareRecord {
  share_reference: string;
  /** Returned exactly once; never persisted client-side. */
  share_secret: string;
  file: SecureFileRecord;
  crypto: { kem: string; kdf: string; cipher: string };
  recipient_resolved: boolean;
}

export interface RedeemResult {
  share_id: string;
  authorized: boolean;
  downloads_remaining: number;
  file: SecureFileRecord | null;
  integrity: string;
  ready: boolean;
}

export interface SecureShareStatus {
  pqc_available: boolean;
  kem_algorithm: string | null;
  crypto: string;
  max_upload_bytes: number;
  malware_scanning: string;
  object_storage: string;
}

export interface SecureFileWithShares extends SecureFileRecord {
  shares: SecureShareRecord[];
}

export interface SecureShareEventRecord {
  id: string;
  event_type: string;
  outcome: string;
  detail: string | null;
  secure_file_id: string | null;
  secure_share_id: string | null;
  correlation_id: string | null;
  timestamp: string | null;
}

export interface SecureShareMetrics {
  files_shared: number;
  total_shares: number;
  active_shares: number;
  expired_shares: number;
  revoked_shares: number;
  exhausted_shares: number;
  blocked_attempts: number;
  integrity_failures: number;
  downloads: number;
  malware_detected: number;
  pqc_ready: boolean;
  kem_algorithm: string | null;
}

export interface MalwareScannerStatus {
  configured: boolean;
  provider: string;
  available: boolean;
  // healthy | starting | unavailable | error | not_configured
  status: string;
  // connected | unavailable | error (absent when not configured)
  connection: string | null;
  // ready | not_ready | unknown (absent when not configured)
  signature_database: string | null;
  version: string | null;
  last_health_check: string | null;
  reason: string | null;
  fail_closed: boolean;
}

export interface MalwareTestResult {
  test: string;
  expected: string;
  result: { status: string; provider: string; detection_name: string | null; scan_time_ms: number; detail: string };
  detection_working: boolean;
}
