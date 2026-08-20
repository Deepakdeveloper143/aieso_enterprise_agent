import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, CheckCircle2, Cpu, Zap, ArrowDown, Loader2, Network, Shield, Globe, Database, Bug } from "lucide-react";

import { api } from "../../services/api";

const AGENT_ICONS: Record<string, any> = {
  security: Shield,
  network: Network,
  quantum: Globe,
  github: Database,
  vulnerability: Bug,
  compliance: CheckCircle2,
  threat_intel: Zap,
};

const AGENT_DESCRIPTIONS: Record<string, string> = {
  security: "Endpoint detection and response - processes, persistence, ransomware",
  network: "Network detection and response - connections, DNS, beaconing",
  quantum: "Post-quantum cryptography - certificates, SSH keys, TLS posture",
  github: "Repository security - secrets, CI workflows, dependencies",
  vulnerability: "Vulnerability scanning - CVE detection, patch management",
  compliance: "Compliance checking - policy enforcement, audit trails",
  threat_intel: "Threat intelligence - IOC matching, threat feeds",
};

export default function AgentsPage() {
  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: () => api.listAgents(),
    refetchInterval: 10_000,
  });

  if (agents.isError) {
    return (
      <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
        <AlertTriangle className="h-4 w-4" /> {(agents.error as Error).message}
      </p>
    );
  }

  const entries = Object.entries(agents.data?.agents ?? {});
  const stats = agents.data?.stats;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold text-slate-100">Multi-Agent Supervisor</h1>
        <p className="text-sm text-slate-400">
          Agent orchestration and workflow status. Agents detect and report; they never remediate.
        </p>
      </header>

      {/* Supervisor Status */}
      {stats && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-100">Supervisor Status</h2>
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-emerald-400" />
              <span className="text-xs text-emerald-400">Active</span>
            </div>
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <Stat label="Active Tasks" value={stats.active_tasks} icon={Cpu} />
            <Stat label="Max Parallel" value={stats.max_parallel} icon={Activity} />
            <Stat label="Registered Types" value={stats.registered_agent_types.length} icon={CheckCircle2} />
            <Stat label="Load" value={`${Math.round((stats.active_tasks / stats.max_parallel) * 100)}%`} icon={Zap} />
          </div>
        </section>
      )}

      {/* Workflow Visualization */}
      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <h2 className="text-sm font-semibold text-slate-100 mb-4">Agent Workflow</h2>
        <div className="flex items-center justify-center gap-2 overflow-x-auto pb-4">
          <WorkflowStep label="Supervisor" active icon={Activity} />
          <ArrowDown className="h-4 w-4 text-slate-600 rotate-90 md:rotate-0" />
          <WorkflowStep label="A2A" active icon={Network} />
          <ArrowDown className="h-4 w-4 text-slate-600 rotate-90 md:rotate-0" />
          <WorkflowStep label="Security" active={entries.some(([type]) => type === 'security')} icon={Shield} />
          <ArrowDown className="h-4 w-4 text-slate-600 rotate-90 md:rotate-0" />
          <WorkflowStep label="Network" active={entries.some(([type]) => type === 'network')} icon={Network} />
          <ArrowDown className="h-4 w-4 text-slate-600 rotate-90 md:rotate-0" />
          <WorkflowStep label="Quantum" active={entries.some(([type]) => type === 'quantum')} icon={Globe} />
          <ArrowDown className="h-4 w-4 text-slate-600 rotate-90 md:rotate-0" />
          <WorkflowStep label="GitHub" active={entries.some(([type]) => type === 'github')} icon={Database} />
        </div>
      </section>

      {/* Agent Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {entries.map(([type, instances]) =>
          instances.map((agent, index) => {
            const Icon = AGENT_ICONS[type] || Activity;
            return (
              <div key={`${type}-${index}`} className="rounded-lg border border-slate-800 bg-slate-900 p-4">
                <div className="flex items-start justify-between mb-3">
                  <div className="flex items-center gap-2">
                    <Icon className="h-5 w-5 text-slate-400" />
                    <div>
                      <h3 className="text-sm font-semibold text-slate-100">{type}</h3>
                      <p className="text-xs text-slate-500">{AGENT_DESCRIPTIONS[type] || 'Detection agent'}</p>
                    </div>
                  </div>
                  <StatusBadge agent={agent} />
                </div>
                
                <div className="space-y-2">
                  <AgentRow label="Status" value={agent.status} />
                  <AgentRow label="Tasks Completed" value={String(agent.metrics.tasks_completed)} />
                  <AgentRow label="Findings Produced" value={String(agent.metrics.total_findings)} />
                  <AgentRow label="Failures" value={String(agent.metrics.tasks_failed)} emphasis={agent.metrics.tasks_failed > 0} />
                  <AgentRow
                    label="Avg Duration"
                    value={
                      agent.metrics.avg_duration_ms
                        ? `${(agent.metrics.avg_duration_ms / 1000).toFixed(1)}s`
                        : "—"
                    }
                  />
                  <AgentRow
                    label="Last Activity"
                    value={agent.last_heartbeat_at ? new Date(agent.last_heartbeat_at).toLocaleString() : "Never"}
                  />
                </div>
              </div>
            );
          }),
        )}
        {entries.length === 0 && !agents.isLoading && (
          <div className="col-span-full text-center py-8">
            <Activity className="h-8 w-8 mx-auto text-slate-600 mb-2" />
            <p className="text-sm text-slate-500">No agents registered.</p>
          </div>
        )}
      </div>
    </div>
  );
}

function WorkflowStep({ label, active, icon: Icon }: { label: string; active: boolean; icon: any }) {
  return (
    <div className={`flex flex-col items-center gap-2 min-w-[80px] ${active ? 'opacity-100' : 'opacity-40'}`}>
      <div className={`w-12 h-12 rounded-full border-2 flex items-center justify-center ${
        active ? 'border-sky-500 bg-sky-950' : 'border-slate-700 bg-slate-800'
      }`}>
        <Icon className={`h-5 w-5 ${active ? 'text-sky-400' : 'text-slate-500'}`} />
      </div>
      <span className={`text-xs ${active ? 'text-slate-200' : 'text-slate-600'}`}>{label}</span>
    </div>
  );
}

function StatusBadge({ agent }: { agent: any }) {
  if (agent.status === 'running') {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-sky-800 bg-sky-950 px-2 py-0.5 text-xs text-sky-300">
        <Loader2 className="h-3 w-3 animate-spin" />
        Running
      </span>
    );
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs ${
        agent.is_healthy
          ? "border-emerald-800 bg-emerald-950 text-emerald-300"
          : "border-red-800 bg-red-950 text-red-300"
      }`}
    >
      {agent.is_healthy ? (
        <>
          <CheckCircle2 className="h-3 w-3" />
          Healthy
        </>
      ) : (
        <>
          <AlertTriangle className="h-3 w-3" />
          Unhealthy
        </>
      )}
    </span>
  );
}

function Stat({ label, value, icon: Icon }: { label: string; value: number | string; icon: any }) {
  return (
    <div className="flex items-center gap-2">
      <Icon className="h-4 w-4 text-slate-600" />
      <div>
        <p className="text-xs text-slate-500">{label}</p>
        <p className="text-sm font-semibold text-slate-200">{value}</p>
      </div>
    </div>
  );
}

function AgentRow({ label, value, emphasis = false }: { label: string; value: string; emphasis?: boolean }) {
  return (
    <div className="flex justify-between gap-2 text-xs">
      <dt className="text-slate-500">{label}</dt>
      <dd className={`tabular-nums ${emphasis ? 'text-red-400 font-medium' : 'text-slate-300'}`}>{value}</dd>
    </div>
  );
}
