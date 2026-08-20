import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Loader2,
  Network,
  ShieldCheck,
  X,
} from "lucide-react";

import { api } from "../../services/api";
import type { A2AAgentCard, A2ATaskSummary } from "../../types";

// Terminal and in-flight status vocabulary, mirrored from the backend
// A2ATaskStatus. Colour communicates outcome, not decoration: a rejected or
// failed hop must read differently from one that completed.
const STATUS_STYLE: Record<string, string> = {
  completed: "border-emerald-800 bg-emerald-950 text-emerald-300",
  running: "border-sky-800 bg-sky-950 text-sky-300",
  accepted: "border-sky-800 bg-sky-950 text-sky-300",
  dispatched: "border-slate-700 bg-slate-800 text-slate-300",
  created: "border-slate-700 bg-slate-800 text-slate-300",
  failed: "border-red-800 bg-red-950 text-red-300",
  timed_out: "border-red-800 bg-red-950 text-red-300",
  rejected: "border-amber-800 bg-amber-950 text-amber-300",
  cancelled: "border-slate-700 bg-slate-800 text-slate-400",
};

function StatusBadge({ status }: { status: string }) {
  const style = STATUS_STYLE[status] ?? "border-slate-700 bg-slate-800 text-slate-300";
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs ${style}`}>
      {status === "running" && <Loader2 className="h-3 w-3 animate-spin" />}
      {status}
    </span>
  );
}

export default function A2AFabricPage() {
  const [selectedTask, setSelectedTask] = useState<string | null>(null);

  const agents = useQuery({
    queryKey: ["a2a-agents"],
    queryFn: () => api.listA2AAgents(),
    refetchInterval: 15_000,
  });

  const tasks = useQuery({
    queryKey: ["a2a-tasks"],
    queryFn: () => api.listA2ATasks({ limit: 100 }),
    refetchInterval: 5_000,
  });

  // Group the flat task ledger into correlation chains. A chain is what a
  // Supervisor → Security → Vulnerability → Threat Intel → Verification flow
  // looks like once persisted: several hops that share one correlation id.
  const chains = useMemo(() => {
    const byCorrelation = new Map<string, A2ATaskSummary[]>();
    for (const task of tasks.data?.tasks ?? []) {
      const key = task.correlation_id || task.task_id;
      const bucket = byCorrelation.get(key) ?? [];
      bucket.push(task);
      byCorrelation.set(key, bucket);
    }
    // Newest chain first, hops within a chain oldest first (execution order).
    return [...byCorrelation.entries()]
      .map(([correlationId, hops]) => ({
        correlationId,
        hops: [...hops].sort((a, b) =>
          (a.created_at ?? "").localeCompare(b.created_at ?? ""),
        ),
      }))
      .sort((a, b) =>
        (b.hops[b.hops.length - 1]?.created_at ?? "").localeCompare(
          a.hops[a.hops.length - 1]?.created_at ?? "",
        ),
      );
  }, [tasks.data]);

  return (
    <div className="space-y-6">
      <header className="flex items-start justify-between">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
            <Network className="h-5 w-5 text-sky-400" /> A2A Fabric
          </h1>
          <p className="text-sm text-slate-400">
            Signed agent-to-agent tasking. Every hop is authenticated, capability-checked, and
            recorded. Privileged actions are never dispatched here — they go through human approval.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs text-slate-500">
          {tasks.isFetching ? (
            <>
              <Loader2 className="h-3.5 w-3.5 animate-spin text-sky-400" /> Live
            </>
          ) : (
            <>
              <span className="h-2 w-2 rounded-full bg-emerald-500" /> Live
            </>
          )}
        </div>
      </header>

      {/* Discovery — the agent cards the fabric can address. */}
      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Agent Discovery</h2>
          {agents.data && (
            <span className="text-xs text-slate-500">
              {agents.data.healthy}/{agents.data.count} healthy
            </span>
          )}
        </div>

        {agents.isError && (
          <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
            <AlertTriangle className="h-4 w-4" /> {(agents.error as Error).message}
          </p>
        )}
        {agents.isLoading && (
          <p className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading cards…
          </p>
        )}

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {(agents.data?.agents ?? []).map((card) => (
            <AgentCardTile key={card.agent_id} card={card} />
          ))}
        </div>
        {agents.data && agents.data.count === 0 && (
          <p className="py-6 text-center text-sm text-slate-500">No agents registered.</p>
        )}
      </section>

      {/* The ledger — real, persisted A2A hops grouped into correlation chains. */}
      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Task Fabric</h2>
          <span className="text-xs text-slate-500">
            {tasks.data?.count ?? 0} tasks · {chains.length} chains
          </span>
        </div>

        {tasks.isError && (
          <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
            <AlertTriangle className="h-4 w-4" /> {(tasks.error as Error).message}
          </p>
        )}

        {!tasks.isError && chains.length === 0 && !tasks.isLoading && (
          <div className="py-10 text-center">
            <Network className="mx-auto mb-2 h-8 w-8 text-slate-600" />
            <p className="text-sm text-slate-500">No A2A tasks recorded yet.</p>
            <p className="mt-1 text-xs text-slate-600">
              Dispatch an agent over A2A and its signed hops appear here.
            </p>
          </div>
        )}

        <div className="space-y-4">
          {chains.map((chain) => (
            <ChainRow
              key={chain.correlationId}
              correlationId={chain.correlationId}
              hops={chain.hops}
              onSelect={setSelectedTask}
            />
          ))}
        </div>
      </section>

      {selectedTask && (
        <TaskInspector taskId={selectedTask} onClose={() => setSelectedTask(null)} />
      )}
    </div>
  );
}

function AgentCardTile({ card }: { card: A2AAgentCard }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-sm font-semibold text-slate-100">{card.name}</span>
        <span
          className={`inline-flex items-center gap-1 text-xs ${
            card.healthy ? "text-emerald-400" : "text-red-400"
          }`}
        >
          {card.healthy ? (
            <CheckCircle2 className="h-3.5 w-3.5" />
          ) : (
            <AlertTriangle className="h-3.5 w-3.5" />
          )}
          {card.healthy ? "healthy" : "unhealthy"}
        </span>
      </div>
      <p className="mb-2 line-clamp-2 text-xs text-slate-500">{card.description}</p>
      <div className="flex flex-wrap gap-1">
        {card.capabilities.slice(0, 6).map((cap) => (
          <span
            key={cap}
            className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-400"
          >
            {cap}
          </span>
        ))}
      </div>
      <div className="mt-2 flex items-center gap-1 text-[11px] text-slate-600">
        <ShieldCheck className="h-3 w-3" /> requires {card.required_permission}
      </div>
    </div>
  );
}

function ChainRow({
  correlationId,
  hops,
  onSelect,
}: {
  correlationId: string;
  hops: A2ATaskSummary[];
  onSelect: (taskId: string) => void;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950 p-3">
      <div className="mb-2 flex items-center gap-2 text-xs text-slate-500">
        <span className="font-mono text-slate-400">{correlationId.slice(0, 8)}</span>
        <span>·</span>
        <span>{hops.length} hop{hops.length === 1 ? "" : "s"}</span>
      </div>
      <div className="flex flex-wrap items-center gap-x-1 gap-y-2">
        {hops.map((hop, index) => (
          <div key={hop.task_id} className="flex items-center gap-1">
            <button
              onClick={() => onSelect(hop.task_id)}
              className="group flex items-center gap-2 rounded border border-slate-800 bg-slate-900 px-2 py-1 text-left hover:border-sky-800 hover:bg-slate-800"
            >
              <span className="text-xs text-slate-300">
                {hop.sender_agent}
                <ArrowRight className="mx-1 inline h-3 w-3 text-slate-600" />
                {hop.recipient_agent}
              </span>
              <StatusBadge status={hop.status} />
              {hop.findings_count > 0 && (
                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-400">
                  {hop.findings_count} findings
                </span>
              )}
              <ChevronRight className="h-3 w-3 text-slate-700 group-hover:text-sky-400" />
            </button>
            {index < hops.length - 1 && (
              <ArrowRight className="h-3.5 w-3.5 shrink-0 text-slate-700" />
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function TaskInspector({ taskId, onClose }: { taskId: string; onClose: () => void }) {
  const task = useQuery({
    queryKey: ["a2a-task", taskId],
    queryFn: () => api.getA2ATask(taskId),
    refetchInterval: 4_000,
  });

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/40" onClick={onClose}>
      <div
        className="h-full w-full max-w-md overflow-y-auto border-l border-slate-800 bg-slate-900 p-5"
        onClick={(event) => event.stopPropagation()}
      >
        <div className="mb-4 flex items-start justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">A2A Task</h3>
            <p className="font-mono text-xs text-slate-500">{taskId}</p>
          </div>
          <button
            onClick={onClose}
            className="rounded p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200"
            aria-label="Close"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {task.isLoading && (
          <p className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading…
          </p>
        )}
        {task.isError && (
          <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
            <AlertTriangle className="h-4 w-4" /> {(task.error as Error).message}
          </p>
        )}

        {task.data && (
          <div className="space-y-4">
            <dl className="space-y-2 text-xs">
              <Row label="From" value={task.data.sender_agent} />
              <Row label="To" value={task.data.recipient_agent} />
              <Row label="Task type" value={task.data.task_type} />
              <Row label="Status" value={<StatusBadge status={task.data.status} />} />
              <Row label="Correlation" value={<span className="font-mono">{task.data.correlation_id}</span>} />
              {task.data.parent_task_id && (
                <Row
                  label="Parent"
                  value={<span className="font-mono">{task.data.parent_task_id}</span>}
                />
              )}
              <Row label="Findings" value={String(task.data.findings_count)} />
            </dl>

            {task.data.requested_capabilities.length > 0 && (
              <div>
                <p className="mb-1 text-xs font-semibold text-slate-400">Requested capabilities</p>
                <div className="flex flex-wrap gap-1">
                  {task.data.requested_capabilities.map((cap) => (
                    <span
                      key={cap}
                      className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-400"
                    >
                      {cap}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {task.data.error && (
              <div className="rounded border border-red-900 bg-red-950 p-2 text-xs text-red-300">
                <span className="font-semibold">{task.data.error.code}</span>
                {task.data.error.message ? ` — ${task.data.error.message}` : ""}
              </div>
            )}

            <div>
              <p className="mb-2 text-xs font-semibold text-slate-400">Lifecycle timeline</p>
              <ol className="space-y-2 border-l border-slate-800 pl-3">
                {task.data.timeline.map((entry, index) => (
                  <li key={index} className="relative">
                    <span className="absolute -left-[15px] top-1 h-2 w-2 rounded-full bg-sky-500" />
                    <p className="text-xs text-slate-200">{entry.event}</p>
                    {entry.detail && <p className="text-[11px] text-slate-500">{entry.detail}</p>}
                    {entry.at && (
                      <p className="text-[11px] text-slate-600">
                        {new Date(entry.at).toLocaleTimeString()}
                      </p>
                    )}
                  </li>
                ))}
                {task.data.timeline.length === 0 && (
                  <li className="text-xs text-slate-600">No lifecycle events recorded.</li>
                )}
              </ol>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <dt className="text-slate-500">{label}</dt>
      <dd className="text-slate-200">{value}</dd>
    </div>
  );
}
