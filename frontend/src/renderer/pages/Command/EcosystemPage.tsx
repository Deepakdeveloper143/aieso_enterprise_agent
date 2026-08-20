import { useMemo } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Loader2 } from "lucide-react";

import { CommandConsole } from "../../components/CommandConsole";
import { api } from "../../services/api";
import { useAuth } from "../../store/auth";

// The security domains that ring the core. Each is a real destination in the
// app; the `metric` is resolved from data actually returned by the backend, or
// left as "—" when this deployment does not expose a cheap count for it. No
// number here is invented — an absent metric renders as a dash, never a guess.
interface Domain {
  id: string;
  label: string;
  route: string;
  permission: string;
  accent: string;
}

const DOMAINS: Domain[] = [
  { id: "security", label: "Security", route: "/findings", permission: "finding:read", accent: "#38bdf8" },
  { id: "agents", label: "Agents", route: "/agents", permission: "agent:read", accent: "#818cf8" },
  { id: "a2a", label: "A2A Fabric", route: "/a2a", permission: "agent:read", accent: "#22d3ee" },
  { id: "investigations", label: "Investigations", route: "/investigations", permission: "scan:read", accent: "#a78bfa" },
  { id: "approvals", label: "Approvals", route: "/approvals", permission: "approval:read", accent: "#f59e0b" },
  { id: "scans", label: "Scans", route: "/scans", permission: "scan:read", accent: "#34d399" },
  { id: "endpoints", label: "Endpoints", route: "/endpoints", permission: "management:read", accent: "#60a5fa" },
  { id: "alerts", label: "Alerts", route: "/alerts", permission: "finding:read", accent: "#fb7185" },
  { id: "vault", label: "Vault", route: "/vault", permission: "secret:manage", accent: "#2dd4bf" },
];

export default function EcosystemPage() {
  const navigate = useNavigate();
  const { has } = useAuth();

  // Only query what this role can actually see. A viewer without approval:read
  // gets no approval count rather than a 403 in the console.
  const exec = useQuery({
    queryKey: ["exec-dashboard"],
    queryFn: () => api.executiveDashboard(),
    enabled: has("report:read"),
    refetchInterval: 20_000,
  });
  const soc = useQuery({
    queryKey: ["soc-dashboard"],
    queryFn: () => api.socDashboard(),
    enabled: has("finding:read"),
    refetchInterval: 15_000,
  });
  const investigations = useQuery({
    queryKey: ["investigation-stats"],
    queryFn: () => api.investigationStats(),
    enabled: has("scan:read"),
    refetchInterval: 20_000,
  });
  const a2a = useQuery({
    queryKey: ["a2a-agents"],
    queryFn: () => api.listA2AAgents(),
    enabled: has("agent:read"),
    refetchInterval: 20_000,
  });

  // Resolve each domain's badge from real fields. `null` means "no metric
  // exposed" and renders as an em dash.
  const metrics = useMemo<Record<string, number | null>>(() => {
    const posture = exec.data?.posture;
    const activity = soc.data?.activity;
    return {
      security: posture?.open_findings ?? null,
      agents: activity?.agents_registered ?? null,
      a2a: a2a.data?.count ?? null,
      investigations: investigations.data?.active ?? null,
      approvals: posture?.pending_decisions ?? null,
      scans: exec.data?.coverage.total_scans ?? null,
      endpoints: null, // no cheap count wired; honest dash rather than a guess
      alerts: null,
      vault: null,
    };
  }, [exec.data, soc.data, investigations.data, a2a.data]);

  const visibleDomains = DOMAINS.filter((d) => has(d.permission));
  const loading = exec.isLoading || soc.isLoading;

  // Ring geometry. The viewBox is a square; nodes sit on a circle around the
  // core so the layout scales with the container instead of a fixed pixel size.
  const size = 640;
  const center = size / 2;
  const radius = 240;

  const posture = exec.data?.posture;
  const unhealthy = soc.data?.activity.agents_unhealthy ?? 0;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold text-slate-100">AI-ESO Command Center</h1>
        <p className="text-sm text-slate-400">
          The operating system at a glance. The core coordinates the Supervisor, the multi-agent
          fabric, and the human-governed remediation loop. Every domain below opens its live
          workspace.
        </p>
      </header>

      <CommandConsole />

      {(exec.isError || soc.isError) && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" />
          {((exec.error || soc.error) as Error)?.message ?? "Failed to load posture."}
        </p>
      )}

      <div className="grid gap-6 lg:grid-cols-[1fr_320px]">
        {/* The signature radial: CORE + domain ring. */}
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="relative mx-auto w-full max-w-2xl">
            <svg viewBox={`0 0 ${size} ${size}`} className="w-full" role="img"
              aria-label="AI-ESO security ecosystem">
              {/* Spokes first, so nodes render on top. */}
              {visibleDomains.map((domain, index) => {
                const angle = (index / visibleDomains.length) * Math.PI * 2 - Math.PI / 2;
                const x = center + radius * Math.cos(angle);
                const y = center + radius * Math.sin(angle);
                return (
                  <line
                    key={`spoke-${domain.id}`}
                    x1={center}
                    y1={center}
                    x2={x}
                    y2={y}
                    stroke="#1e293b"
                    strokeWidth={2}
                  />
                );
              })}

              {/* Core. */}
              <circle cx={center} cy={center} r={78} fill="#0b1220" stroke="#334155" strokeWidth={2} />
              <circle cx={center} cy={center} r={78} fill="url(#coreGlow)" opacity={0.5} />
              <text x={center} y={center - 10} textAnchor="middle" className="fill-slate-100"
                style={{ fontSize: 18, fontWeight: 700 }}>
                AI-ESO
              </text>
              <text x={center} y={center + 12} textAnchor="middle" className="fill-slate-400"
                style={{ fontSize: 11 }}>
                {posture ? `risk ${Math.round(posture.average_risk_score)}` : "core"}
              </text>
              {posture && (
                <text x={center} y={center + 30} textAnchor="middle" className="fill-amber-400"
                  style={{ fontSize: 10 }}>
                  {posture.pending_decisions} pending approval{posture.pending_decisions === 1 ? "" : "s"}
                </text>
              )}
              <defs>
                <radialGradient id="coreGlow">
                  <stop offset="0%" stopColor="#0ea5e9" stopOpacity={0.35} />
                  <stop offset="100%" stopColor="#0ea5e9" stopOpacity={0} />
                </radialGradient>
              </defs>

              {/* Domain nodes. */}
              {visibleDomains.map((domain, index) => {
                const angle = (index / visibleDomains.length) * Math.PI * 2 - Math.PI / 2;
                const x = center + radius * Math.cos(angle);
                const y = center + radius * Math.sin(angle);
                const metric = metrics[domain.id];
                return (
                  <g
                    key={domain.id}
                    transform={`translate(${x}, ${y})`}
                    onClick={() => navigate(domain.route)}
                    style={{ cursor: "pointer" }}
                    tabIndex={0}
                    role="button"
                    aria-label={`${domain.label}${metric != null ? `, ${metric}` : ""}`}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") navigate(domain.route);
                    }}
                  >
                    <circle r={44} fill="#0f172a" stroke={domain.accent} strokeWidth={1.5} />
                    <text textAnchor="middle" y={-4} className="fill-slate-200"
                      style={{ fontSize: 11, fontWeight: 600 }}>
                      {domain.label}
                    </text>
                    <text textAnchor="middle" y={16} style={{ fontSize: 15, fontWeight: 700, fill: domain.accent }}>
                      {metric != null ? metric : "—"}
                    </text>
                  </g>
                );
              })}
            </svg>

            {loading && (
              <div className="absolute inset-0 flex items-center justify-center">
                <Loader2 className="h-6 w-6 animate-spin text-sky-400" />
              </div>
            )}
          </div>
        </section>

        {/* The five-question posture summary, all from real fields. */}
        <section className="space-y-3">
          <PostureCard
            label="Open findings"
            value={posture?.open_findings}
            sub={
              posture
                ? `${posture.unresolved_critical_and_high} critical/high unresolved`
                : undefined
            }
            tone={posture && posture.unresolved_critical_and_high > 0 ? "danger" : "neutral"}
          />
          <PostureCard
            label="Pending approvals"
            value={posture?.pending_decisions}
            sub="Awaiting a human decision"
            tone={posture && posture.pending_decisions > 0 ? "warn" : "neutral"}
          />
          <PostureCard
            label="Active investigations"
            value={investigations.data?.active}
            sub={
              investigations.data
                ? `${investigations.data.total} total`
                : undefined
            }
            tone="neutral"
          />
          <PostureCard
            label="Agents registered"
            value={soc.data?.activity.agents_registered}
            sub={unhealthy > 0 ? `${unhealthy} unhealthy` : "all healthy"}
            tone={unhealthy > 0 ? "danger" : "good"}
          />
          <PostureCard
            label="Findings (24h)"
            value={soc.data?.activity.findings_last_24h}
            sub="Detected in the last day"
            tone="neutral"
          />
        </section>
      </div>
    </div>
  );
}

function PostureCard({
  label,
  value,
  sub,
  tone,
}: {
  label: string;
  value: number | undefined;
  sub?: string;
  tone: "neutral" | "good" | "warn" | "danger";
}) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100",
    good: "text-emerald-400",
    warn: "text-amber-400",
    danger: "text-red-400",
  };
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-1 text-2xl font-semibold tabular-nums ${toneStyle[tone]}`}>
        {value != null ? value : "—"}
      </p>
      {sub && <p className="mt-0.5 text-xs text-slate-500">{sub}</p>}
    </div>
  );
}
