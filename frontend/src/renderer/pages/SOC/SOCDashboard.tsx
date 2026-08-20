import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, ArrowRight, Clock, Loader2, Shield, CheckCircle2, XCircle, Zap } from "lucide-react";
import { Link } from "react-router-dom";
import { useState } from "react";

import { ConnectionStatus } from "../../components/ConnectionStatus";
import { SeverityBadge } from "../../components/Severity";
import { api } from "../../services/api";
import { useRealTimeUpdates } from "../../hooks";

// Beyond this, a pending decision has been waiting long enough that it is
// worth drawing attention to. Approvals expire after 24h by default, so a
// queue item older than this is at risk of expiring undecided.
const STALE_QUEUE_HOURS = 12;

export default function SOCDashboardPage() {
  const [recentEvents, setRecentEvents] = useState<any[]>([]);

  const dashboard = useQuery({
    queryKey: ["dashboard", "soc"],
    queryFn: () => api.socDashboard(),
    refetchInterval: 30_000,
  });

  // Real-time updates. The status drives the indicator directly, so it can only
  // read LIVE / RECONNECTING / OFFLINE as the socket actually is.
  const { status: realtimeStatus } = useRealTimeUpdates({
    enabled: true,
    onFrame: (frame) => {
      // Handle real-time events
      if (frame.topic === "finding" || frame.topic === "approval" || frame.topic === "scan") {
        setRecentEvents(prev => [frame, ...prev].slice(0, 10));
      }
    },
  });

  if (dashboard.isLoading) {
    return (
      <p className="flex items-center gap-2 p-6 text-sm text-slate-500">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading operations view…
      </p>
    );
  }
  if (dashboard.isError) {
    return (
      <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
        <AlertTriangle className="h-4 w-4" /> {(dashboard.error as Error).message}
      </p>
    );
  }

  const data = dashboard.data!;
  const { by_risk: byRisk, total_pending: pending, oldest_pending_hours: oldest } = data.queue;
  const stale = oldest !== null && oldest >= STALE_QUEUE_HOURS;
  const healthyAgents = data.activity.agents_registered - data.activity.agents_unhealthy;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">SOC Operations Center</h1>
          <p className="text-sm text-slate-400">Real-time security operations and decision queue</p>
        </div>
        <div className="flex items-center gap-2 text-xs text-slate-500">
          <Activity className="h-3 w-3" />
          Updated {new Date(data.generated_at).toLocaleTimeString()}
        </div>
      </header>

      {data.activity.agents_unhealthy > 0 && (
        <div className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>
            {data.activity.agents_unhealthy} agent(s) unhealthy — detection coverage is incomplete,
            so an empty queue does not mean a clean estate.
          </span>
        </div>
      )}

      {/* Key Metrics */}
      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Metric
          label="Awaiting Decision"
          value={pending}
          hint="Pending approvals"
          icon={Clock}
          emphasis={pending > 0}
        />
        <Metric
          label="Oldest Queue Item"
          value={oldest === null ? "—" : `${oldest}h`}
          hint={stale ? "Approvals expire after 24h" : "Time since oldest pending"}
          icon={AlertTriangle}
          emphasis={stale}
        />
        <Metric
          label="New Findings (24h)"
          value={data.activity.findings_last_24h}
          hint="Recent detections"
          icon={Zap}
        />
        <Metric
          label="Agent Health"
          value={`${healthyAgents}/${data.activity.agents_registered}`}
          hint="Healthy / registered"
          icon={Shield}
          emphasis={data.activity.agents_unhealthy > 0}
        />
      </section>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,340px)_minmax(0,1fr)]">
        {/* Queue Overview */}
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Approval Queue</h2>
            <Link
              to="/approvals"
              className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300"
            >
              View all <ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          </div>
          {pending > 0 ? (
            <div className="space-y-3">
              <div className="flex items-center justify-between text-xs text-slate-500">
                <span>Total pending</span>
                <span className="text-slate-200">{pending}</span>
              </div>
              <ul className="space-y-2">
                {Object.entries(byRisk)
                  .filter(([, count]) => count > 0)
                  .map(([risk, count]) => (
                    <li key={risk} className="flex items-center justify-between gap-3">
                      <SeverityBadge value={risk} />
                      <span className="tabular-nums text-sm text-slate-200">{count}</span>
                    </li>
                  ))}
              </ul>
            </div>
          ) : (
            <div className="py-6 text-center text-sm text-slate-500">
              <CheckCircle2 className="h-5 w-5 mx-auto mb-2 text-emerald-400" />
              Nothing awaiting a decision
            </div>
          )}
        </section>

        {/* Recent Findings */}
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Latest Findings</h2>
            <Link
              to="/findings"
              className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300"
            >
              All findings <ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          </div>
          {data.recent_findings.length > 0 ? (
            <ul className="divide-y divide-slate-800">
              {data.recent_findings.slice(0, 5).map((finding) => (
                <li key={finding.id} className="flex items-start gap-3 py-2">
                  <SeverityBadge value={finding.severity} />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm text-slate-200" title={finding.title}>
                      {finding.title}
                    </p>
                    <div className="flex items-center gap-2 mt-1 text-xs text-slate-500">
                      <span>{finding.finding_type}</span>
                      {finding.created_at && (
                        <>
                          <span className="text-slate-600">·</span>
                          <span>{new Date(finding.created_at).toLocaleString()}</span>
                        </>
                      )}
                    </div>
                  </div>
                  <span className="shrink-0 tabular-nums text-xs text-slate-400">
                    {finding.risk_score.toFixed(0)}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <div className="py-6 text-center text-sm text-slate-500">
              <CheckCircle2 className="h-5 w-5 mx-auto mb-2 text-emerald-400" />
              No open findings
            </div>
          )}
        </section>
      </div>

      {/* Agent Coverage and Recent Scans */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Detection Agents</h2>
          <ul className="space-y-2">
            {data.agents.map((agent) => (
              <li key={agent.agent_type} className="flex items-center justify-between gap-3 p-2 rounded bg-slate-950">
                <div className="flex items-center gap-2">
                  {agent.healthy ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                  ) : (
                    <XCircle className="h-4 w-4 text-red-400" />
                  )}
                  <span className="text-sm text-slate-200">{agent.agent_type}</span>
                </div>
                <div className="flex items-center gap-3 text-xs text-slate-500">
                  <span className={agent.healthy ? "text-emerald-400" : "text-red-400"}>
                    {agent.healthy ? "healthy" : "unhealthy"}
                  </span>
                  <span>·</span>
                  <span>{agent.findings_produced} findings</span>
                  {agent.failures > 0 && (
                    <>
                      <span>·</span>
                      <span className="text-red-400">{agent.failures} failures</span>
                    </>
                  )}
                </div>
              </li>
            ))}
            {data.agents.length === 0 && (
              <li className="py-4 text-center text-sm text-slate-500">No agents registered.</li>
            )}
          </ul>
        </section>

        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Recent Scans</h2>
            <Link
              to="/scans"
              className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300"
            >
              Run scan <ArrowRight className="h-3 w-3" aria-hidden="true" />
            </Link>
          </div>
          {data.recent_scans.length > 0 ? (
            <ul className="divide-y divide-slate-800">
              {data.recent_scans.map((scan) => (
                <li key={scan.id} className="flex items-center justify-between gap-3 py-2">
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-slate-200">{scan.agent_type}</span>
                    {scan.status === "completed" && (
                      <CheckCircle2 className="h-3 w-3 text-emerald-400" />
                    )}
                  </div>
                  <div className="flex items-center gap-3 text-xs text-slate-500">
                    <span className="tabular-nums">{scan.findings_count} findings</span>
                    {scan.critical_count > 0 && (
                      <span className="text-red-400">{scan.critical_count} critical</span>
                    )}
                    <span className="inline-flex items-center gap-1 tabular-nums">
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      {scan.duration_seconds != null ? `${scan.duration_seconds}s` : "—"}
                    </span>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <div className="py-6 text-center text-sm text-slate-500">
              No scans yet — an empty queue reflects missing coverage, not a clean estate.
            </div>
          )}
        </section>
      </div>

      {/* Real-time Events */}
      {recentEvents.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Live Events</h2>
            <ConnectionStatus status={realtimeStatus} />
          </div>
          <ul className="space-y-2">
            {recentEvents.map((event, index) => (
              <li key={index} className="flex items-start gap-2 p-2 rounded bg-slate-950 text-xs">
                <span className="text-slate-500">{new Date(event.occurred_at || new Date()).toLocaleTimeString()}</span>
                <span className="text-slate-300">{event.topic}</span>
                {event.payload && (
                  <span className="text-slate-500 truncate flex-1">
                    {typeof event.payload === 'string' ? event.payload.slice(0, 50) : JSON.stringify(event.payload).slice(0, 50)}...
                  </span>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}

      <SecureSharePanel />
    </div>
  );
}

// Quantum-Safe Secure Share metrics — real backend counts, no fabrication.
function SecureSharePanel() {
  const metrics = useQuery({
    queryKey: ["dashboard", "secure-share"],
    queryFn: () => api.secureShareMetrics(),
    refetchInterval: 30_000,
  });
  const m = metrics.data;
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold text-slate-200">Quantum-Safe Secure Share</h2>
        <span className={`rounded border px-2 py-0.5 text-[10px] ${
          m?.pqc_ready ? "border-emerald-900 bg-emerald-950 text-emerald-300" : "border-red-900 bg-red-950 text-red-300"
        }`}>
          {m?.pqc_ready ? `${m.kem_algorithm ?? "PQC"} ready` : "PQC unavailable"}
        </span>
      </div>
      {metrics.isError ? (
        <p className="text-xs text-slate-500">Metrics unavailable.</p>
      ) : (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
          <ShareStat label="Files shared" value={m?.files_shared ?? 0} />
          <ShareStat label="Active" value={m?.active_shares ?? 0} tone="good" />
          <ShareStat label="Expired" value={m?.expired_shares ?? 0} />
          <ShareStat label="Revoked" value={m?.revoked_shares ?? 0} />
          <ShareStat label="Downloads" value={m?.downloads ?? 0} />
          <ShareStat label="Blocked" value={m?.blocked_attempts ?? 0} tone={(m?.blocked_attempts ?? 0) > 0 ? "warn" : "neutral"} />
          <ShareStat label="Integrity fails" value={m?.integrity_failures ?? 0} tone={(m?.integrity_failures ?? 0) > 0 ? "danger" : "neutral"} />
        </div>
      )}
    </section>
  );
}

function ShareStat({ label, value, tone = "neutral" }: { label: string; value: number; tone?: "neutral" | "good" | "warn" | "danger" }) {
  const cls: Record<string, string> = {
    neutral: "text-slate-100", good: "text-emerald-400", warn: "text-amber-400", danger: "text-red-400",
  };
  return (
    <div className="rounded border border-slate-800 bg-slate-950 p-2">
      <p className="text-[10px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 text-lg font-semibold tabular-nums ${cls[tone]}`}>{value}</p>
    </div>
  );
}

function Metric({
  label,
  value,
  hint,
  emphasis,
  icon: Icon,
}: {
  label: string;
  value: number | string;
  hint?: string;
  emphasis?: boolean;
  icon?: any;
}) {
  return (
    <div
      className={`rounded-lg border bg-slate-900 p-4 ${
        emphasis ? "border-amber-900" : "border-slate-800"
      }`}
    >
      <div className="flex items-start justify-between">
        <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
        {Icon && <Icon className="h-4 w-4 text-slate-600" />}
      </div>
      <p
        className={`mt-2 text-2xl font-semibold tabular-nums ${
          emphasis ? "text-amber-300" : "text-slate-100"
        }`}
      >
        {value}
      </p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}
