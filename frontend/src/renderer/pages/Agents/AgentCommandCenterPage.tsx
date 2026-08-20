import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  ChevronRight,
  Cpu,
  Loader2,
  Network,
  ShieldCheck,
  X,
  XCircle,
} from "lucide-react";

import { ConnectionStatus } from "../../components/ConnectionStatus";
import { useRealTimeUpdates } from "../../hooks";
import { api } from "../../services/api";
import type { A2AAgentCard, A2ATaskSummary, AgentInfo } from "../../types";

// One agent, merged from the two registries: /agents supplies live health and
// metrics, /a2a/agents supplies the advertised card (capabilities, version,
// required permission). Neither is invented — a field absent from both renders
// as a dash.
interface MergedAgent {
  type: string;
  info?: AgentInfo;
  card?: A2AAgentCard;
}

function successRate(m?: AgentInfo["metrics"]): number | null {
  if (!m) return null;
  const decided = m.tasks_completed + m.tasks_failed;
  if (decided === 0) return null;
  return Math.round((m.tasks_completed / decided) * 100);
}

export default function AgentCommandCenterPage() {
  const navigate = useNavigate();
  const [selectedAgent, setSelectedAgent] = useState<string | null>(null);
  const [selectedTask, setSelectedTask] = useState<string | null>(null);

  const { status: realtime } = useRealTimeUpdates({ enabled: true });

  const agents = useQuery({
    queryKey: ["agents"],
    queryFn: () => api.listAgents(),
    refetchInterval: 10_000,
  });
  const cards = useQuery({
    queryKey: ["a2a-agents"],
    queryFn: () => api.listA2AAgents(),
    refetchInterval: 15_000,
  });
  const tasks = useQuery({
    queryKey: ["a2a-tasks"],
    queryFn: () => api.listA2ATasks({ limit: 100 }),
    refetchInterval: 5_000,
  });

  // Merge the two registries by agent type.
  const merged = useMemo<MergedAgent[]>(() => {
    const byType = new Map<string, MergedAgent>();
    for (const [type, instances] of Object.entries(agents.data?.agents ?? {})) {
      byType.set(type, { type, info: instances[0] });
    }
    for (const card of cards.data?.agents ?? []) {
      const existing = byType.get(card.agent_id) ?? { type: card.agent_id };
      existing.card = card;
      byType.set(card.agent_id, existing);
    }
    return [...byType.values()].sort((a, b) => a.type.localeCompare(b.type));
  }, [agents.data, cards.data]);

  const stats = agents.data?.stats;
  const healthy = merged.filter((a) => a.info?.is_healthy ?? a.card?.healthy).length;
  const failing = merged.filter(
    (a) => (a.info && (a.info.metrics.tasks_failed > 0 || a.info.metrics.error_count > 0)),
  );

  const selected = merged.find((a) => a.type === selectedAgent) ?? null;

  if (agents.isError) {
    return (
      <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
        <AlertTriangle className="h-4 w-4" /> {(agents.error as Error).message}
      </p>
    );
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
            <Bot className="h-5 w-5 text-sky-400" /> AI Agent Command Center
          </h1>
          <p className="text-sm text-slate-400">
            The Supervisor's live agent registry, capabilities, A2A activity, and task lifecycle.
            Agents detect and report; they never remediate.
          </p>
        </div>
        <ConnectionStatus status={realtime} />
      </header>

      {/* 1 — Agent Overview */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6">
        <Tile label="Agents" value={merged.length} icon={Bot} />
        <Tile label="Healthy" value={`${healthy}/${merged.length}`} tone={healthy === merged.length ? "good" : "danger"} icon={ShieldCheck} />
        <Tile label="Active tasks" value={stats?.active_tasks ?? "—"} icon={Activity} />
        <Tile label="Max parallel" value={stats?.max_parallel ?? "—"} icon={Cpu} />
        <Tile label="A2A tasks" value={tasks.data?.count ?? "—"} icon={Network} />
        <Tile label="With failures" value={failing.length} tone={failing.length > 0 ? "warn" : "good"} icon={AlertTriangle} />
      </div>

      {/* 3 — Agent Topology */}
      <Topology agents={merged} onSelect={setSelectedAgent} platformUp={!!agents.data} />

      {/* 2 — Agent Health Grid */}
      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <h2 className="mb-3 text-sm font-semibold text-slate-100">Agent Health</h2>
        {agents.isLoading && (
          <p className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading agents…
          </p>
        )}
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {merged.map((a) => (
            <HealthCard key={a.type} agent={a} onClick={() => setSelectedAgent(a.type)} />
          ))}
        </div>
        {merged.length === 0 && !agents.isLoading && (
          <p className="py-6 text-center text-sm text-slate-500">No agents registered.</p>
        )}
      </section>

      {/* 5 — Capability Matrix */}
      <CapabilityMatrix agents={merged} />

      {/* 8 — Errors / Failures */}
      <FailureView agents={failing} tasks={tasks.data?.tasks ?? []} onOpenTask={setSelectedTask} />

      {/* 6 + 9 — A2A Activity (the real agent audit trail) */}
      <A2AActivity
        tasks={tasks.data?.tasks ?? []}
        loading={tasks.isLoading}
        error={tasks.error as Error | undefined}
        onOpenTask={setSelectedTask}
      />

      {/* 4 — Agent Detail Drawer */}
      {selected && <AgentDrawer agent={selected} onClose={() => setSelectedAgent(null)} onOpenFindings={() => navigate("/findings")} />}

      {/* 7 — Task Lifecycle Drawer */}
      {selectedTask && <TaskDrawer taskId={selectedTask} onClose={() => setSelectedTask(null)} />}
    </div>
  );
}

// ---------------------------------------------------------------------------

const STATUS_DOT: Record<string, string> = {
  running: "bg-sky-400",
  idle: "bg-emerald-400",
  completed: "bg-emerald-400",
  failed: "bg-red-400",
  blocked: "bg-amber-400",
};

function HealthCard({ agent, onClick }: { agent: MergedAgent; onClick: () => void }) {
  const healthy = agent.info?.is_healthy ?? agent.card?.healthy ?? true;
  const status = agent.info?.status ?? agent.card?.status ?? "idle";
  const m = agent.info?.metrics;
  const rate = successRate(m);
  return (
    <button
      onClick={onClick}
      className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-left hover:border-sky-800"
    >
      <div className="mb-2 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className={`h-2 w-2 rounded-full ${STATUS_DOT[status] ?? "bg-slate-500"}`} />
          <span className="text-sm font-semibold text-slate-100">{agent.type}</span>
        </div>
        <span className={`inline-flex items-center gap-1 text-xs ${healthy ? "text-emerald-400" : "text-red-400"}`}>
          {healthy ? <CheckCircle2 className="h-3.5 w-3.5" /> : <AlertTriangle className="h-3.5 w-3.5" />}
          {healthy ? "healthy" : "unhealthy"}
        </span>
      </div>
      <div className="grid grid-cols-3 gap-1 text-[11px]">
        <Metric label="done" value={m ? m.tasks_completed : "—"} />
        <Metric label="failed" value={m ? m.tasks_failed : "—"} warn={!!m && m.tasks_failed > 0} />
        <Metric label="findings" value={m ? m.total_findings : "—"} />
        <Metric label="avg" value={m && m.avg_duration_ms ? `${(m.avg_duration_ms / 1000).toFixed(1)}s` : "—"} />
        <Metric label="load" value={m ? agent.info!.load : "—"} />
        <Metric label="success" value={rate != null ? `${rate}%` : "—"} />
      </div>
    </button>
  );
}

function Metric({ label, value, warn = false }: { label: string; value: string | number; warn?: boolean }) {
  return (
    <div>
      <p className="text-slate-600">{label}</p>
      <p className={`tabular-nums ${warn ? "text-red-400" : "text-slate-300"}`}>{value}</p>
    </div>
  );
}

function Topology({ agents, onSelect, platformUp }: { agents: MergedAgent[]; onSelect: (t: string) => void; platformUp: boolean }) {
  const specialized = agents.filter((a) => a.type !== "verification");
  const hasVerification = agents.some((a) => a.type === "verification");
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h2 className="mb-4 text-sm font-semibold text-slate-100">Topology</h2>
      <div className="flex flex-col items-center gap-3">
        <TopoNode label="Supervisor" active={platformUp} icon={Cpu} />
        <ArrowRight className="h-4 w-4 rotate-90 text-slate-700" />
        <TopoNode label="A2A Router" active={platformUp} icon={Network} />
        <ArrowRight className="h-4 w-4 rotate-90 text-slate-700" />
        <div className="flex flex-wrap justify-center gap-2">
          {specialized.map((a) => {
            const healthy = a.info?.is_healthy ?? a.card?.healthy ?? true;
            return (
              <button
                key={a.type}
                onClick={() => onSelect(a.type)}
                className={`rounded border px-2 py-1 text-xs hover:border-sky-700 ${
                  healthy ? "border-slate-700 bg-slate-950 text-slate-300" : "border-red-800 bg-red-950 text-red-300"
                }`}
              >
                {a.type}
              </button>
            );
          })}
        </div>
        {hasVerification && (
          <>
            <ArrowRight className="h-4 w-4 rotate-90 text-slate-700" />
            <TopoNode label="Verification" active onClick={() => onSelect("verification")} icon={ShieldCheck} />
          </>
        )}
      </div>
    </section>
  );
}

function TopoNode({ label, active, icon: Icon, onClick }: { label: string; active: boolean; icon: typeof Cpu; onClick?: () => void }) {
  return (
    <button
      onClick={onClick}
      disabled={!onClick}
      className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs ${
        active ? "border-sky-700 bg-sky-950 text-sky-200" : "border-slate-700 bg-slate-800 text-slate-500"
      } ${onClick ? "hover:border-sky-500" : ""}`}
    >
      <Icon className="h-3.5 w-3.5" /> {label}
    </button>
  );
}

function CapabilityMatrix({ agents }: { agents: MergedAgent[] }) {
  const rows = agents.flatMap((a) =>
    (a.card?.capabilities ?? []).map((cap) => ({
      agent: a.type,
      cap,
      permission: a.card?.required_permission ?? "agent:dispatch",
    })),
  );
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h2 className="mb-3 text-sm font-semibold text-slate-100">Capability Matrix</h2>
      {rows.length === 0 ? (
        <p className="py-4 text-center text-sm text-slate-500">No capabilities discovered.</p>
      ) : (
        <div className="max-h-72 overflow-y-auto rounded border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-slate-900 text-[11px] uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-3 py-2">Agent</th>
                <th className="px-3 py-2">Capability</th>
                <th className="px-3 py-2">Permission</th>
                <th className="px-3 py-2">Risk</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr key={i} className="border-b border-slate-900 last:border-0">
                  <td className="px-3 py-1.5 text-slate-300">{r.agent}</td>
                  <td className="px-3 py-1.5 font-mono text-slate-400">{r.cap}</td>
                  <td className="px-3 py-1.5 text-slate-500">{r.permission}</td>
                  <td className="px-3 py-1.5">
                    <span className="rounded bg-emerald-950 px-1.5 py-0.5 text-[10px] text-emerald-300">read</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="mt-2 text-[11px] text-slate-600">
        Advertised A2A capabilities are read-only — privileged actions are never dispatchable over
        A2A, so they are not listed. Permission is enforced by the backend.
      </p>
    </section>
  );
}

function FailureView({ agents, tasks, onOpenTask }: { agents: MergedAgent[]; tasks: A2ATaskSummary[]; onOpenTask: (id: string) => void }) {
  const failedTasks = tasks.filter((t) => ["failed", "timed_out", "rejected"].includes(t.status) || t.error_code);
  if (agents.length === 0 && failedTasks.length === 0) return null;
  return (
    <section className="rounded-lg border border-red-900/50 bg-red-950/20 p-4">
      <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-red-200">
        <AlertTriangle className="h-4 w-4" /> Errors &amp; Failures
      </h2>
      {agents.length > 0 && (
        <div className="mb-3 flex flex-wrap gap-2">
          {agents.map((a) => (
            <span key={a.type} className="rounded border border-red-800 bg-red-950 px-2 py-1 text-xs text-red-300">
              {a.type}: {a.info!.metrics.tasks_failed} failed · {a.info!.metrics.error_count} errors
            </span>
          ))}
        </div>
      )}
      {failedTasks.length > 0 && (
        <ul className="space-y-1">
          {failedTasks.slice(0, 10).map((t) => (
            <li key={t.task_id}>
              <button
                onClick={() => onOpenTask(t.task_id)}
                className="flex w-full items-center gap-2 rounded border border-red-900 bg-red-950/40 px-2 py-1 text-left text-xs text-red-200 hover:border-red-700"
              >
                <XCircle className="h-3.5 w-3.5" />
                {t.sender_agent} → {t.recipient_agent}
                <span className="ml-auto font-mono">{t.error_code ?? t.status}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function A2AActivity({ tasks, loading, error, onOpenTask }: { tasks: A2ATaskSummary[]; loading: boolean; error?: Error; onOpenTask: (id: string) => void }) {
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h2 className="mb-3 text-sm font-semibold text-slate-100">A2A Activity &amp; Task Trail</h2>
      {error && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-2 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {error.message}
        </p>
      )}
      {loading && <p className="flex items-center gap-2 text-sm text-slate-500"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</p>}
      {!loading && tasks.length === 0 && !error && (
        <p className="py-6 text-center text-sm text-slate-500">No A2A tasks recorded yet.</p>
      )}
      <ul className="space-y-1">
        {tasks.slice(0, 20).map((t) => (
          <li key={t.task_id}>
            <button
              onClick={() => onOpenTask(t.task_id)}
              className="flex w-full items-center gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-1.5 text-left text-xs hover:border-sky-800"
            >
              <span className="font-mono text-slate-500">{(t.correlation_id || t.task_id).slice(0, 8)}</span>
              <span className="text-slate-300">
                {t.sender_agent}
                <ArrowRight className="mx-1 inline h-3 w-3 text-slate-600" />
                {t.recipient_agent}
              </span>
              <StatusBadge status={t.status} />
              {t.findings_count > 0 && <span className="text-slate-500">{t.findings_count} findings</span>}
              <ChevronRight className="ml-auto h-3.5 w-3.5 text-slate-700" />
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}

function StatusBadge({ status }: { status: string }) {
  const style: Record<string, string> = {
    completed: "text-emerald-300",
    running: "text-sky-300",
    failed: "text-red-300",
    timed_out: "text-red-300",
    rejected: "text-amber-300",
  };
  return <span className={`text-[11px] ${style[status] ?? "text-slate-400"}`}>{status}</span>;
}

function AgentDrawer({ agent, onClose, onOpenFindings }: { agent: MergedAgent; onClose: () => void; onOpenFindings: () => void }) {
  const m = agent.info?.metrics;
  const rate = successRate(m);
  return (
    <Drawer title={agent.type} onClose={onClose}>
      <div className="space-y-4 text-xs">
        <Row label="Version" value={agent.card?.version ?? "—"} />
        <Row label="Status" value={agent.info?.status ?? agent.card?.status ?? "—"} />
        <Row label="Health" value={(agent.info?.is_healthy ?? agent.card?.healthy) ? "healthy" : "unhealthy"} />
        <Row label="Available" value={agent.info ? String(agent.info.is_available) : "—"} />
        <Row label="Load" value={agent.info ? String(agent.info.load) : "—"} />
        <Row label="Last heartbeat" value={agent.info?.last_heartbeat_at ? new Date(agent.info.last_heartbeat_at).toLocaleString() : "—"} />
        {agent.card?.description && <p className="text-slate-400">{agent.card.description}</p>}

        <div>
          <p className="mb-1 font-semibold text-slate-400">Metrics</p>
          <div className="grid grid-cols-3 gap-2">
            <Metric label="started" value={m ? m.tasks_started : "—"} />
            <Metric label="completed" value={m ? m.tasks_completed : "—"} />
            <Metric label="failed" value={m ? m.tasks_failed : "—"} warn={!!m && m.tasks_failed > 0} />
            <Metric label="findings" value={m ? m.total_findings : "—"} />
            <Metric label="avg" value={m && m.avg_duration_ms ? `${(m.avg_duration_ms / 1000).toFixed(1)}s` : "—"} />
            <Metric label="success" value={rate != null ? `${rate}%` : "—"} />
          </div>
        </div>

        {agent.card && agent.card.capabilities.length > 0 && (
          <div>
            <p className="mb-1 font-semibold text-slate-400">Capabilities</p>
            <div className="flex flex-wrap gap-1">
              {agent.card.capabilities.map((c) => (
                <span key={c} className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-400">{c}</span>
              ))}
            </div>
          </div>
        )}

        {m && m.total_findings > 0 && (
          <button onClick={onOpenFindings} className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300">
            <ArrowRight className="h-3.5 w-3.5" /> View findings this agent produced
          </button>
        )}
      </div>
    </Drawer>
  );
}

function TaskDrawer({ taskId, onClose }: { taskId: string; onClose: () => void }) {
  const task = useQuery({ queryKey: ["a2a-task", taskId], queryFn: () => api.getA2ATask(taskId), refetchInterval: 4_000 });
  return (
    <Drawer title="A2A Task Lifecycle" onClose={onClose}>
      {task.isLoading && <p className="flex items-center gap-2 text-sm text-slate-500"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</p>}
      {task.isError && <p className="rounded border border-red-900 bg-red-950 p-2 text-xs text-red-300">{(task.error as Error).message}</p>}
      {task.data && (
        <div className="space-y-3 text-xs">
          <Row label="From" value={task.data.sender_agent} />
          <Row label="To" value={task.data.recipient_agent} />
          <Row label="Task type" value={task.data.task_type} />
          <Row label="Status" value={task.data.status} />
          <Row label="Correlation" value={<span className="font-mono">{task.data.correlation_id}</span>} />
          <Row label="Findings" value={String(task.data.findings_count)} />
          {task.data.error && (
            <div className="rounded border border-red-900 bg-red-950 p-2 text-red-300">
              {task.data.error.code}{task.data.error.message ? ` — ${task.data.error.message}` : ""}
            </div>
          )}
          <div>
            <p className="mb-2 font-semibold text-slate-400">Lifecycle</p>
            <ol className="space-y-2 border-l border-slate-800 pl-3">
              {task.data.timeline.map((e, i) => (
                <li key={i} className="relative">
                  <span className="absolute -left-[15px] top-1 h-2 w-2 rounded-full bg-sky-500" />
                  <p className="text-slate-200">{e.event}</p>
                  {e.detail && <p className="text-slate-500">{e.detail}</p>}
                  {e.at && <p className="text-slate-600">{new Date(e.at).toLocaleTimeString()}</p>}
                </li>
              ))}
              {task.data.timeline.length === 0 && <li className="text-slate-600">No lifecycle events.</li>}
            </ol>
          </div>
        </div>
      )}
    </Drawer>
  );
}

function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: React.ReactNode }) {
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/40" onClick={onClose}>
      <div className="h-full w-full max-w-md overflow-y-auto border-l border-slate-800 bg-slate-900 p-5" onClick={(e) => e.stopPropagation()}>
        <div className="mb-4 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          <button onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-slate-500">{label}</span>
      <span className="text-slate-200">{value}</span>
    </div>
  );
}

function Tile({ label, value, tone = "neutral", icon: Icon }: { label: string; value: number | string; tone?: "neutral" | "good" | "warn" | "danger"; icon: typeof Bot }) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100",
    good: "text-emerald-400",
    warn: "text-amber-400",
    danger: "text-red-400",
  };
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
      <div className="mb-1 flex items-center gap-1.5 text-[11px] uppercase tracking-wide text-slate-500">
        <Icon className="h-3 w-3" /> {label}
      </div>
      <p className={`text-lg font-semibold tabular-nums ${toneStyle[tone]}`}>{value}</p>
    </div>
  );
}
