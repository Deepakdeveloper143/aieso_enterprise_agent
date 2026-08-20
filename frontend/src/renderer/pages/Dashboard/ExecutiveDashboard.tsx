import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { AlertTriangle, Loader2, Shield, Activity, Clock, CheckCircle2, Cpu, Zap, Globe, Database, Eye, Brain, Network } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  Area,
  AreaChart,
} from "recharts";

import { SeverityBadge } from "../../components/Severity";
import { RiskGauge } from "../../components/RiskGauge";
import { AIONetworkVisualization } from "../../components/AIONetworkVisualization";
import { api } from "../../services/api";

// One hue per severity, consistent with the badges elsewhere. The chart is
// never the only place a severity is named — the axis labels carry it too, so
// the meaning survives for anyone who cannot separate these hues.
const SEVERITY_COLOUR: Record<string, string> = {
  critical: "#dc2626",
  high: "#ea580c",
  medium: "#d97706",
  low: "#0284c7",
  informational: "#64748b",
};

export default function ExecutiveDashboardPage() {
  const navigate = useNavigate();
  const dashboard = useQuery({
    queryKey: ["dashboard", "executive"],
    queryFn: () => api.executiveDashboard(),
    refetchInterval: 30_000,
  });
  // The topology below reflects the real agent registry, not a fixed picture.
  // A node is only "active" if that agent is actually registered and healthy.
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: () => api.listAgents(),
    refetchInterval: 15_000,
  });

  if (dashboard.isLoading) {
    return (
      <p className="flex items-center gap-2 p-6 text-sm text-slate-500">
        <Loader2 className="h-4 w-4 animate-spin" /> Loading posture…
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
  const severityData = Object.entries(data.findings_by_severity)
    .filter(([key]) => key in SEVERITY_COLOUR)
    .map(([severity, count]) => ({ severity, count }));

  const hasFindings = data.posture.open_findings > 0;
  const securityHealth = calculateSecurityHealth(data.posture.average_risk_score, data.posture.unresolved_critical_and_high);

  // Node status straight from the registry: idle when an agent is not present,
  // error when it is present but unhealthy, active when present and healthy.
  const platformUp = !!agents.data;
  const agentStatus = (type: string): "active" | "warning" | "error" | "idle" => {
    const instances = agents.data?.agents?.[type];
    if (!instances || instances.length === 0) return "idle";
    if (instances.some((a) => !a.is_healthy)) return "error";
    return "active";
  };
  const isUp = (type: string) => agentStatus(type) === "active";

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 mb-1">
            <Brain className="h-6 w-6 text-blue-400" />
            <h1 className="text-2xl font-bold text-slate-100 typography-ai">AI-ESO Command Center</h1>
          </div>
          <p className="text-sm text-slate-400">
            AI Security Operating System • Multi-Agent Security Operations
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700">
            <div className="w-2 h-2 bg-emerald-500 rounded-full animate-pulse" />
            <span className="text-xs text-slate-300">Supervisor Active</span>
          </div>
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Activity className="h-3 w-3" />
            Updated {new Date(data.generated_at).toLocaleTimeString()}
          </div>
        </div>
      </header>

      {/* AI Network Visualization - Supervisor → A2A → Agents */}
      <section className="rounded-xl border border-slate-800 bg-slate-900 p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Zap className="h-4 w-4 text-blue-400" />
            Live AI Security Operations
          </h2>
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 bg-emerald-500 rounded-full" />
              Active
            </span>
            <span className="flex items-center gap-1">
              <div className="w-2 h-2 bg-amber-500 rounded-full" />
              Warning
            </span>
          </div>
        </div>
        <AIONetworkVisualization
          nodes={[
            { id: 'supervisor', label: 'Supervisor', icon: Brain, status: platformUp ? 'active' : 'idle', position: { x: 50, y: 15 } },
            { id: 'a2a', label: 'A2A Network', icon: Network, status: platformUp ? 'active' : 'idle', position: { x: 50, y: 35 } },
            { id: 'security', label: 'Security', icon: Shield, status: agentStatus('security'), position: { x: 20, y: 55 } },
            { id: 'network', label: 'Network', icon: Network, status: agentStatus('network'), position: { x: 40, y: 55 } },
            { id: 'quantum', label: 'Quantum', icon: Globe, status: agentStatus('quantum'), position: { x: 60, y: 55 } },
            { id: 'github', label: 'GitHub', icon: Database, status: agentStatus('github'), position: { x: 80, y: 55 } },
            { id: 'verification', label: 'Verification', icon: CheckCircle2, status: agentStatus('verification'), position: { x: 50, y: 75 } },
          ]}
          edges={[
            { from: 'supervisor', to: 'a2a', active: platformUp },
            { from: 'a2a', to: 'security', active: isUp('security') },
            { from: 'a2a', to: 'network', active: isUp('network') },
            { from: 'a2a', to: 'quantum', active: isUp('quantum') },
            { from: 'a2a', to: 'github', active: isUp('github') },
            { from: 'security', to: 'verification', active: isUp('security') && isUp('verification') },
            { from: 'network', to: 'verification', active: isUp('network') && isUp('verification') },
          ]}
          onNodeClick={(nodeId) => navigate(nodeId === 'a2a' ? '/a2a' : '/agents')}
        />
      </section>

      {/* AI-OS Security Health Score */}
      <section className="card-elevated">
        <div className="flex items-center justify-between mb-6">
          <div>
            <h2 className="text-lg font-semibold text-slate-100 flex items-center gap-2">
              <Eye className="h-5 w-5 text-blue-400" />
              AI-ESO Security Health
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Organization-wide security posture assessment
            </p>
          </div>
          <div className={`px-4 py-2 rounded-lg text-sm font-bold ${
            securityHealth >= 80 ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
            securityHealth >= 60 ? 'bg-amber-950 text-amber-300 border border-amber-800' :
            'bg-red-950 text-red-300 border border-red-800'
          }`}>
            {securityHealth}/100
          </div>
        </div>
        <div className="flex items-center gap-8">
          <div className="flex-1">
            <RiskGauge score={securityHealth} severity={securityHealth >= 80 ? "low" : securityHealth >= 60 ? "medium" : "high"} />
          </div>
          <div className="flex-1 space-y-3">
            <p className="text-base text-slate-200">
              {securityHealth >= 80 ? "✓ Good security posture - AI systems operating normally" : 
               securityHealth >= 60 ? "⚠ Moderate risk level - AI systems detecting anomalies" : 
               "🔴 High risk detected - AI systems identifying critical threats"}
            </p>
            <div className="grid grid-cols-2 gap-4 text-sm">
              <div className="bg-slate-900 rounded-lg p-3 border border-slate-800">
                <span className="text-slate-500 block text-xs">Average Risk Score</span>
                <span className="text-lg font-semibold text-slate-200">{data.posture.average_risk_score.toFixed(1)}/100</span>
              </div>
              <div className="bg-slate-900 rounded-lg p-3 border border-slate-800">
                <span className="text-slate-500 block text-xs">Highest Risk</span>
                <span className="text-lg font-semibold text-slate-200">{data.posture.highest_risk_score}/100</span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* AI-OS Key Metrics */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <AIMetric
          label="Active AI Agents"
          value={data.posture.open_findings}
          hint="AI agents processing security events"
          icon={Cpu}
          emphasis={true}
          color="blue"
        />
        <AIMetric
          label="Critical Threats"
          value={data.posture.unresolved_critical_and_high}
          hint="High-priority vulnerabilities detected"
          icon={AlertTriangle}
          emphasis={data.posture.unresolved_critical_and_high > 0}
          color="red"
        />
        <AIMetric
          label="Human Approvals"
          value={data.posture.pending_decisions}
          hint="Awaiting human-in-the-loop decisions"
          icon={Clock}
          emphasis={data.posture.pending_decisions > 0}
          color="amber"
        />
        <AIMetric
          label="Remediated"
          value={data.decisions.approved}
          hint="Successfully automated remediations"
          icon={CheckCircle2}
          emphasis={false}
          color="emerald"
        />
      </section>

      {!hasFindings && (
        <p className="rounded border border-slate-800 bg-slate-900 p-4 text-sm text-slate-400">
          No open findings recorded.{" "}
          {data.coverage.total_scans === 0
            ? "No scan has run yet — this reflects missing coverage rather than a clean estate."
            : "The last scan completed without producing unresolved findings."}
        </p>
      )}

      {/* Charts Section */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Findings by Severity">
          {severityData.some((d) => d.count > 0) ? (
            <ResponsiveContainer width="100%" height={250}>
              <BarChart data={severityData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#64748b" fontSize={12} />
                <YAxis dataKey="severity" type="category" stroke="#64748b" fontSize={12} width={80} />
                <Tooltip
                  contentStyle={{ background: "#0f172a", border: "1px solid #1e293b", fontSize: 12 }}
                  labelStyle={{ color: "#e2e8f0" }}
                />
                <Bar dataKey="count" radius={[0, 3, 3, 0]}>
                  {severityData.map((entry) => (
                    <Cell key={entry.severity} fill={SEVERITY_COLOUR[entry.severity]} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          ) : (
            <Empty>Nothing open.</Empty>
          )}
        </Panel>

        <Panel title={`Findings Trend (${data.trend.days} days)`}>
          {data.trend.points.length > 0 ? (
            <>
              <ResponsiveContainer width="100%" height={250}>
                <AreaChart data={data.trend.points}>
                  <defs>
                    <linearGradient id="colorCount" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.3}/>
                      <stop offset="95%" stopColor="#38bdf8" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ background: "#0f172a", border: "1px solid #1e293b", fontSize: 12 }}
                    labelStyle={{ color: "#e2e8f0" }}
                  />
                  <Area
                    type="monotone"
                    dataKey="count"
                    stroke="#38bdf8"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#colorCount)"
                    dot={data.trend.points.length <= 7 ? { r: 4, fill: "#38bdf8" } : false}
                  />
                </AreaChart>
              </ResponsiveContainer>
              {data.trend.points.length < 2 && (
                <p className="mt-2 text-xs text-slate-500">
                  Only one day of history so far — not enough to read a direction from.
                </p>
              )}
            </>
          ) : (
            <Empty>No findings recorded in this window.</Empty>
          )}
        </Panel>
      </div>

      {/* Risk Table and Coverage */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Highest Risk Findings">
          {data.top_risks.length > 0 ? (
            <ul className="divide-y divide-slate-800">
              {data.top_risks.slice(0, 5).map((risk) => (
                <li key={risk.id} className="flex items-start gap-3 py-3">
                  <SeverityBadge value={risk.severity} />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm text-slate-200" title={risk.title}>
                      {risk.title}
                    </p>
                    <div className="flex items-center gap-2 mt-1">
                      {risk.asset_path && (
                        <p className="truncate text-xs text-slate-500" title={risk.asset_path}>
                          {risk.asset_path}
                        </p>
                      )}
                      <span className="text-xs text-slate-600">·</span>
                      <p className="text-xs text-slate-500">{risk.finding_type}</p>
                    </div>
                  </div>
                  <div className="shrink-0 text-right">
                    <span className="block tabular-nums text-sm font-medium text-slate-300">
                      {risk.risk_score.toFixed(0)}
                    </span>
                    <span className="text-xs text-slate-500">risk</span>
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <Empty>Nothing open.</Empty>
          )}
        </Panel>

        <Panel title="Decision Workflow">
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <Tally label="Approved" value={data.decisions.approved} color="emerald" />
              <Tally label="Rejected" value={data.decisions.rejected} color="red" />
              <Tally label="Pending" value={data.decisions.pending} color="amber" />
              <Tally label="Expired" value={data.decisions.expired} color="slate" />
            </div>
            <div className="pt-3 border-t border-slate-800">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-500">Scan Coverage</span>
                <span className="text-slate-300">{data.coverage.total_scans} scans</span>
              </div>
              {data.coverage.last_scan_at && (
                <div className="flex items-center justify-between text-xs mt-1">
                  <span className="text-slate-500">Last Scan</span>
                  <span className="text-slate-300">{new Date(data.coverage.last_scan_at).toLocaleString()}</span>
                </div>
              )}
            </div>
          </div>
        </Panel>
      </div>
    </div>
  );
}

function calculateSecurityHealth(avgRisk: number, criticalHigh: number): number {
  // Calculate a security health score (0-100) based on risk metrics
  // Lower average risk and fewer critical/high findings = higher health score
  const riskPenalty = avgRisk * 0.4;
  const criticalPenalty = criticalHigh * 5;
  const healthScore = Math.max(0, Math.min(100, 100 - riskPenalty - criticalPenalty));
  return Math.round(healthScore);
}

function AIMetric({
  label,
  value,
  hint,
  suffix,
  emphasis,
  icon: Icon,
  color = "blue",
}: {
  label: string;
  value: number;
  hint?: string;
  suffix?: string;
  emphasis?: boolean;
  icon?: any;
  color?: "blue" | "red" | "amber" | "emerald";
}) {
  const colorClasses = {
    blue: "border-blue-900 bg-blue-950/50",
    red: "border-red-900 bg-red-950/50",
    amber: "border-amber-900 bg-amber-950/50",
    emerald: "border-emerald-900 bg-emerald-950/50",
  };

  const textColors = {
    blue: "text-blue-300",
    red: "text-red-300",
    amber: "text-amber-300",
    emerald: "text-emerald-300",
  };

  return (
    <div
      className={`card data-flow ${colorClasses[color]} ${emphasis ? 'ai-glow' : ''}`}
    >
      <div className="flex items-start justify-between mb-3">
        <p className="text-xs uppercase tracking-wide text-slate-400 font-semibold">{label}</p>
        {Icon && <Icon className={`h-5 w-5 ${textColors[color]}`} />}
      </div>
      <p
        className={`mt-2 text-3xl font-bold tabular-nums ${emphasis ? textColors[color] : "text-slate-100"}`}
      >
        {value}
        {suffix && <span className="text-lg text-slate-500 ml-1">{suffix}</span>}
      </p>
      {hint && <p className="mt-2 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="card">
      <h2 className="mb-4 text-sm font-semibold text-slate-100 flex items-center gap-2">
        <Activity className="h-4 w-4 text-blue-400" />
        {title}
      </h2>
      {children}
    </section>
  );
}

function Tally({ label, value, color = "slate" }: { label: string; value: number; color?: "emerald" | "red" | "amber" | "slate" }) {
  const colorClasses = {
    emerald: "border-emerald-800 bg-emerald-950 text-emerald-300",
    red: "border-red-800 bg-red-950 text-red-300",
    amber: "border-amber-800 bg-amber-950 text-amber-300",
    slate: "border-slate-800 bg-slate-950 text-slate-100",
  };

  return (
    <div className={`rounded border p-3 ${colorClasses[color]}`}>
      <dt className="text-xs uppercase tracking-wide opacity-80">{label}</dt>
      <dd className="mt-1 text-lg font-semibold tabular-nums">{value}</dd>
    </div>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="py-8 text-center text-sm text-slate-500">{children}</p>;
}
