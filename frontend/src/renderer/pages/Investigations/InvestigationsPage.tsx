import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Ban,
  Check,
  CircleDashed,
  Loader2,
  Play,
  Plus,
  ShieldAlert,
  SkipForward,
  TriangleAlert,
  UserRoundCog,
  X,
} from "lucide-react";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";

import { RiskGauge } from "../../components/RiskGauge";
import { SeverityBadge } from "../../components/Severity";
import { Dialog, ErrorBanner, Field, formatDateTime, inputClass } from "../../components/ui";
import { api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type {
  InvestigationDetail,
  InvestigationStage,
  InvestigationSummary,
  InvestigationTaskRecord,
} from "../../types";

// The engine's progress stages, in order. Terminal outcomes are excluded —
// they are a result, not a step, and rendering them in the same row as
// "correlating" would suggest an investigation passes through them.
const PROGRESS: InvestigationStage[] = [
  "created",
  "planning",
  "queued",
  "investigating",
  "correlating",
  "assessing_risk",
  "explaining",
  "recommending",
];

const STAGE_LABEL: Record<string, string> = {
  created: "Created",
  planning: "Planning",
  queued: "Queued",
  investigating: "Investigating",
  correlating: "Correlating",
  assessing_risk: "Risk",
  explaining: "Explanation",
  recommending: "Recommendation",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
  escalated: "Escalated",
};

const TERMINAL: InvestigationStage[] = ["completed", "failed", "cancelled", "escalated"];

export default function InvestigationsPage() {
  const navigate = useNavigate();
  // The open investigation lives in the URL, so /investigations/{id} deep-links
  // straight to its timeline and the command palette can jump to a specific one.
  const { id: selected } = useParams<{ id?: string }>();
  const [creating, setCreating] = useState(false);
  const [activeOnly, setActiveOnly] = useState(false);
  const { has } = useAuth();
  const openInvestigation = (id: string) => navigate(`/investigations/${id}`);

  const list = useQuery({
    queryKey: ["investigations", "list", activeOnly],
    queryFn: () => api.listInvestigations({ active_only: activeOnly, limit: 100 }),
    // Polled rather than pushed. An investigation runs for minutes and the
    // stage changes a handful of times, so a short poll is cheaper than
    // holding a socket open per open tab.
    refetchInterval: 5_000,
  });

  return (
    <div className="grid h-full grid-cols-1 gap-6 xl:grid-cols-[minmax(0,420px)_minmax(0,1fr)]">
      <section className="flex min-h-0 flex-col">
        <header className="mb-3 flex items-start justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold text-slate-100">Investigations</h1>
            <p className="text-sm text-slate-400">
              Several agents against one incident, correlated into a single result.
            </p>
          </div>
          {has("scan:run") && (
            <button
              onClick={() => setCreating(true)}
              className="inline-flex shrink-0 items-center gap-1.5 rounded bg-sky-700 px-3 py-1.5 text-sm text-white hover:bg-sky-600"
            >
              <Plus className="h-4 w-4" /> New
            </button>
          )}
        </header>

        <label className="mb-2 flex items-center gap-2 text-xs text-slate-400">
          <input
            type="checkbox"
            checked={activeOnly}
            onChange={(e) => setActiveOnly(e.target.checked)}
            className="rounded border-slate-600 bg-slate-900"
          />
          Running only
        </label>

        {list.isError && <ErrorBanner error={list.error as Error} />}

        <div className="min-h-0 flex-1 overflow-y-auto rounded-lg border border-slate-800">
          {list.data?.investigations.length === 0 && (
            <p className="p-8 text-center text-sm text-slate-500">
              {activeOnly ? "Nothing running." : "No investigations yet."}
            </p>
          )}
          <ul>
            {list.data?.investigations.map((investigation) => (
              <ListRow
                key={investigation.id}
                investigation={investigation}
                selected={investigation.id === selected}
                onSelect={() => openInvestigation(investigation.id)}
              />
            ))}
          </ul>
        </div>
      </section>

      <section className="min-h-0 overflow-y-auto">
        {selected ? (
          <DetailPanel id={selected} />
        ) : (
          <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
            Select an investigation to see its agents and timeline.
          </div>
        )}
      </section>

      {creating && (
        <CreateDialog onClose={() => setCreating(false)} onCreated={openInvestigation} />
      )}
    </div>
  );
}

function ListRow({
  investigation,
  selected,
  onSelect,
}: {
  investigation: InvestigationSummary;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <li>
      <button
        onClick={onSelect}
        aria-current={selected}
        className={`w-full border-b border-slate-800 p-3 text-left hover:bg-slate-900 ${
          selected ? "bg-slate-900" : ""
        }`}
      >
        <div className="flex items-start justify-between gap-2">
          <p className="min-w-0 flex-1 truncate text-sm font-medium text-slate-100">
            {investigation.title}
          </p>
          <StageBadge stage={investigation.stage} />
        </div>
        <p className="mt-1 text-xs text-slate-500">
          {investigation.investigation_type} · {formatDateTime(investigation.created_at)}
        </p>
        {investigation.findings_total > 0 && (
          <p className="mt-1 flex items-center gap-2 text-xs">
            <span className="text-slate-400">
              {investigation.findings_total} finding(s)
            </span>
            {investigation.highest_severity && (
              <SeverityBadge value={investigation.highest_severity} />
            )}
            <span className="tabular-nums text-slate-500">
              risk {investigation.risk_score.toFixed(0)}
            </span>
          </p>
        )}
      </button>
    </li>
  );
}

function StageBadge({ stage }: { stage: string }) {
  const style =
    stage === "completed"
      ? "border-emerald-800 bg-emerald-950 text-emerald-300"
      : stage === "failed"
        ? "border-red-800 bg-red-950 text-red-300"
        : stage === "cancelled"
          ? "border-slate-700 bg-slate-800 text-slate-400"
          : stage === "escalated"
            ? "border-amber-800 bg-amber-950 text-amber-300"
            : "border-sky-800 bg-sky-950 text-sky-300";

  return (
    <span
      className={`shrink-0 rounded border px-1.5 py-0.5 text-xs ${style}`}
      title={`Stage: ${stage}`}
    >
      {STAGE_LABEL[stage] ?? stage}
    </span>
  );
}

// ---------------------------------------------------------------------------
// Detail
// ---------------------------------------------------------------------------

function DetailPanel({ id }: { id: string }) {
  const client = useQueryClient();
  const { has } = useAuth();

  const detail = useQuery({
    queryKey: ["investigations", id],
    queryFn: () => api.getInvestigation(id),
    // Stops polling once the investigation reaches a terminal stage: a
    // completed record does not change, and continuing to poll it would keep
    // every open tab querying forever.
    refetchInterval: (query) =>
      query.state.data && TERMINAL.includes(query.state.data.stage) ? false : 3_000,
  });

  const cancel = useMutation({
    mutationFn: (reason: string) => api.cancelInvestigation(id, reason),
    onSuccess: () => client.invalidateQueries({ queryKey: ["investigations"] }),
  });
  const escalate = useMutation({
    mutationFn: (reason: string) => api.escalateInvestigation(id, reason),
    onSuccess: () => client.invalidateQueries({ queryKey: ["investigations"] }),
  });
  const run = useMutation({
    mutationFn: () => api.runInvestigation(id),
    onSuccess: () => client.invalidateQueries({ queryKey: ["investigations"] }),
  });

  if (detail.isError) return <ErrorBanner error={detail.error as Error} />;
  if (!detail.data) {
    return (
      <p className="flex items-center gap-2 p-8 text-sm text-slate-500">
        <Loader2 className="h-5 w-5 animate-spin" /> Loading…
      </p>
    );
  }

  const investigation = detail.data;
  const running = !TERMINAL.includes(investigation.stage);

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-slate-100">{investigation.title}</h2>
          <p className="text-sm text-slate-400">{investigation.summary}</p>
        </div>
        <div className="flex shrink-0 gap-2">
          {investigation.stage === "created" && has("scan:run") && (
            <button
              onClick={() => run.mutate()}
              disabled={run.isPending}
              className="inline-flex items-center gap-1.5 rounded bg-sky-700 px-3 py-1.5 text-sm text-white hover:bg-sky-600 disabled:opacity-40"
            >
              {run.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Play className="h-4 w-4" />
              )}
              Start
            </button>
          )}
          {running && has("scan:run") && (
            <button
              onClick={() => {
                const reason = window.prompt("Why is this being stopped?");
                if (reason?.trim()) cancel.mutate(reason.trim());
              }}
              className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800"
            >
              <Ban className="h-4 w-4" /> Cancel
            </button>
          )}
          {running && has("approval:decide") && (
            <button
              onClick={() => {
                const reason = window.prompt("Why does this need a person?");
                if (reason?.trim()) escalate.mutate(reason.trim());
              }}
              className="inline-flex items-center gap-1.5 rounded border border-amber-800 bg-amber-950 px-3 py-1.5 text-sm text-amber-200 hover:bg-amber-900"
            >
              <UserRoundCog className="h-4 w-4" /> Escalate
            </button>
          )}
        </div>
      </header>

      {(cancel.isError || escalate.isError || run.isError) && (
        <ErrorBanner error={(cancel.error ?? escalate.error ?? run.error) as Error} />
      )}

      <Timeline investigation={investigation} />
      <Outcome investigation={investigation} />
      <AgentGraph investigation={investigation} />
      <Recommendations investigation={investigation} />
    </div>
  );
}

/**
 * The stage timeline.
 *
 * Rendered from persisted transitions, not inferred from the current stage, so
 * the duration of each step survives a restart and an after-action review can
 * see where the time actually went.
 */
function Timeline({ investigation }: { investigation: InvestigationDetail }) {
  const reached = new Map(
    investigation.timeline.map((entry) => [entry.to_stage, entry]),
  );
  const terminal = TERMINAL.includes(investigation.stage) ? investigation.stage : null;

  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h3 className="mb-4 text-sm font-semibold text-slate-100">Investigation Timeline</h3>
      
      {/* Visual Timeline */}
      <div className="mb-4">
        <div className="flex items-center justify-between mb-2">
          <div className="flex-1 h-2 bg-slate-800 rounded-full overflow-hidden">
            {PROGRESS.map((stage, index) => {
              const currentIndex = PROGRESS.indexOf(investigation.stage);
              
              return (
                <div
                  key={stage}
                  className={`h-full transition-all ${
                    index <= currentIndex ? 'bg-sky-500' : 'bg-slate-800'
                  }`}
                  style={{ width: `${100 / PROGRESS.length}%` }}
                />
              );
            })}
          </div>
        </div>
        <div className="flex justify-between text-xs text-slate-500">
          <span>Started</span>
          <span>{investigation.started_at ? formatDateTime(investigation.started_at) : '—'}</span>
        </div>
      </div>

      {/* Stage List */}
      <ol className="space-y-2">
        {PROGRESS.map((stage) => {
          const entry = reached.get(stage);
          const isCurrent = investigation.stage === stage;
          const isCompleted = entry && investigation.stage !== stage;

          return (
            <li key={stage} className="flex items-center gap-3 text-sm">
              <div className={`w-8 h-8 rounded-full flex items-center justify-center ${
                isCompleted 
                  ? 'bg-emerald-600 text-white' 
                  : isCurrent 
                    ? 'bg-sky-500 text-white ring-2 ring-sky-500 ring-offset-2 ring-offset-slate-900' 
                    : 'bg-slate-800 text-slate-600'
              }`}>
                {isCompleted ? (
                  <Check className="h-4 w-4" />
                ) : isCurrent ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <CircleDashed className="h-4 w-4" />
                )}
              </div>
              <div className="flex-1">
                <span className={isCompleted || isCurrent ? "text-slate-200 font-medium" : "text-slate-600"}>
                  {STAGE_LABEL[stage]}
                </span>
                {entry && entry.duration_ms > 0 && (
                  <span className="ml-2 text-xs text-slate-500">
                    ({(entry.duration_ms / 1000).toFixed(1)}s)
                  </span>
                )}
              </div>
              {entry && entry.at && (
                <span className="text-xs text-slate-500">
                  {new Date(entry.at).toLocaleTimeString()}
                </span>
              )}
            </li>
          );
        })}

        {terminal && terminal !== "completed" && (
          <li className="flex items-center gap-3 border-t border-slate-800 pt-2 text-sm">
            <div className={`w-8 h-8 rounded-full flex items-center justify-center ${
              terminal === "failed" ? "bg-red-600 text-white" :
              terminal === "escalated" ? "bg-amber-600 text-white" :
              "bg-slate-800 text-slate-600"
            }`}>
              {terminal === "failed" ? (
                <TriangleAlert className="h-4 w-4" />
              ) : terminal === "escalated" ? (
                <UserRoundCog className="h-4 w-4" />
              ) : (
                <X className="h-4 w-4" />
              )}
            </div>
            <span className="text-slate-200 font-medium">{STAGE_LABEL[terminal]}</span>
          </li>
        )}
      </ol>

      {investigation.error && (
        <div className="mt-4 rounded border border-red-900 bg-red-950 p-3">
          <p className="text-xs text-red-300">
            <strong className="text-red-200">Error:</strong> {investigation.error}
          </p>
        </div>
      )}
      {investigation.cancelled_reason && (
        <div className="mt-4 rounded border border-slate-800 bg-slate-950 p-3">
          <p className="text-xs text-slate-400">
            <strong>Cancelled:</strong> {investigation.cancelled_reason}
          </p>
        </div>
      )}
      {investigation.escalation_reason && (
        <div className="mt-4 rounded border border-amber-900 bg-amber-950/50 p-3">
          <p className="text-xs text-amber-300">
            <strong className="text-amber-200">Escalated:</strong> {investigation.escalation_reason}
          </p>
        </div>
      )}
    </section>
  );
}

function Outcome({ investigation }: { investigation: InvestigationDetail }) {
  if (investigation.stage === "created") return null;

  return (
    <section className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
      <div className="flex flex-wrap items-center gap-6 text-xs">
        {/*
          The gauge replaces the plain risk number. Same value from the same
          field — a reader can see at a glance whether an investigation is
          near the top of the scale, which a bare figure does not convey.
        */}
        <RiskGauge
          score={investigation.risk_score}
          severity={investigation.highest_severity}
        />
        <Stat label="Findings" value={investigation.findings_total} />
        <Stat
          label="Corroborated"
          value={investigation.correlation_count}
          hint="Indicators reported independently by more than one agent."
        />
        <Stat
          label="Approvals raised"
          value={investigation.approvals_raised}
          hint="Findings severe enough to need a human decision before anything is applied."
        />
      </div>

      {investigation.explanation && (
        <div>
          <p className="whitespace-pre-wrap text-sm text-slate-300">
            {investigation.explanation}
          </p>
          {/*
            Stated rather than implied. Every figure above is computed from
            agent output regardless; this says only whether the prose was
            rewritten by a model.
          */}
          <p className="mt-2 text-xs text-slate-500">
            {investigation.explanation_ai_generated
              ? "Wording generated by a model. Every figure above is computed from agent output."
              : "Written from agent output. No model was involved."}
          </p>
        </div>
      )}
    </section>
  );
}

function Stat({
  label,
  value,
  warn,
  hint,
}: {
  label: string;
  value: string | number;
  warn?: boolean;
  hint?: string;
}) {
  return (
    <div title={hint}>
      <p className="text-slate-500">{label}</p>
      <p className={`text-lg tabular-nums ${warn ? "text-amber-400" : "text-slate-200"}`}>
        {value}
      </p>
    </div>
  );
}

/**
 * The dependency graph, grouped by level.
 *
 * Everything in one level ran concurrently. Showing the structure rather than
 * a flat list is what makes a skipped task legible — "this never ran because
 * its dependency failed" is only visible if the dependency is visible.
 */
function AgentGraph({ investigation }: { investigation: InvestigationDetail }) {
  const byKey = new Map(investigation.tasks.map((task) => [task.task_key, task]));

  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h3 className="mb-3 text-sm font-semibold text-slate-100">Agents</h3>
      <div className="space-y-3">
        {investigation.plan.levels.map((level, index) => (
          <div key={index}>
            <p className="mb-1.5 text-xs uppercase tracking-wide text-slate-600">
              {index === 0 ? "First" : `After step ${index}`}
              {level.length > 1 && " · run together"}
            </p>
            <div className="grid gap-2 sm:grid-cols-2">
              {level.map((key) => {
                const task = byKey.get(key);
                return task ? <TaskCard key={key} task={task} /> : null;
              })}
            </div>
          </div>
        ))}
      </div>
    </section>
  );
}

function TaskCard({ task }: { task: InvestigationTaskRecord }) {
  const icon =
    task.status === "succeeded" ? (
      <Check className="h-4 w-4 text-emerald-400" aria-hidden="true" />
    ) : task.status === "running" ? (
      <Loader2 className="h-4 w-4 animate-spin text-sky-400" aria-hidden="true" />
    ) : task.status === "skipped" || task.status === "cancelled" ? (
      <SkipForward className="h-4 w-4 text-slate-500" aria-hidden="true" />
    ) : task.status === "pending" ? (
      <CircleDashed className="h-4 w-4 text-slate-700" aria-hidden="true" />
    ) : (
      <TriangleAlert className="h-4 w-4 text-red-400" aria-hidden="true" />
    );

  return (
    <div className="rounded border border-slate-800 bg-slate-950 p-2.5">
      <div className="flex items-center gap-2">
        {icon}
        <span className="text-sm text-slate-200">{task.agent_type}</span>
        {task.optional && (
          <span
            className="rounded border border-slate-700 px-1 text-xs text-slate-500"
            title="A failure here degrades the result but does not make it incomplete."
          >
            optional
          </span>
        )}
        {task.duration_ms > 0 && (
          <span className="ml-auto tabular-nums text-xs text-slate-500">
            {(task.duration_ms / 1000).toFixed(1)}s
          </span>
        )}
      </div>

      {task.findings_count > 0 && (
        <p className="mt-1 text-xs text-slate-400">
          {task.findings_count} finding(s)
          {Object.entries(task.severity_counts).length > 0 && (
            <span className="text-slate-600">
              {" — "}
              {Object.entries(task.severity_counts)
                .map(([severity, count]) => `${count} ${severity}`)
                .join(", ")}
            </span>
          )}
        </p>
      )}

      {task.attempt > 1 && (
        <p className="mt-1 text-xs text-slate-500">
          Succeeded on attempt {task.attempt} of {task.max_attempts}.
        </p>
      )}

      {/*
        The reason a task did not run matters more than the fact. "Skipped"
        alone reads as a choice; the dependency that blocked it is what tells
        someone whether the result can be trusted.
      */}
      {task.error && <p className="mt-1 text-xs text-red-400">{task.error}</p>}
      {task.skip_reason && <p className="mt-1 text-xs text-slate-500">{task.skip_reason}</p>}
    </div>
  );
}

function Recommendations({ investigation }: { investigation: InvestigationDetail }) {
  if (!investigation.recommendations.length) return null;

  return (
    <section className="space-y-2">
      <h3 className="text-sm font-semibold text-slate-100">What to do next</h3>
      {investigation.recommendations.map((item, index) => (
        <article
          key={index}
          className="rounded-lg border border-slate-800 bg-slate-900 p-3"
        >
          <div className="flex items-start gap-2">
            <SeverityBadge value={item.priority} />
            <p className="text-sm font-medium text-slate-100">{item.action}</p>
          </div>
          <p className="mt-1 text-xs text-slate-400">{item.rationale}</p>
          {item.evidence.length > 0 && (
            <ul className="mt-2 space-y-0.5 border-t border-slate-800 pt-2 text-xs text-slate-500">
              {item.evidence.map((line, i) => (
                <li key={i}>· {line}</li>
              ))}
            </ul>
          )}
        </article>
      ))}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

function CreateDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const client = useQueryClient();
  const [type, setType] = useState("");
  const [title, setTitle] = useState("");
  const [start, setStart] = useState(true);

  const playbooks = useQuery({
    queryKey: ["investigations", "playbooks"],
    queryFn: () => api.investigationPlaybooks(),
  });

  const create = useMutation({
    mutationFn: () =>
      api.createInvestigation({
        investigation_type: type,
        title: title.trim() || null,
        start,
      }),
    onSuccess: (created) => {
      client.invalidateQueries({ queryKey: ["investigations"] });
      onCreated(created.id);
      onClose();
    },
  });

  const chosen = playbooks.data?.playbooks.find((p) => p.investigation_type === type);

  return (
    <Dialog title="Start an investigation" onClose={onClose}>
      <Field label="Type">
        <select
          value={type}
          onChange={(e) => setType(e.target.value)}
          className={inputClass}
        >
          <option value="">Choose a playbook…</option>
          {playbooks.data?.playbooks.map((playbook) => (
            <option key={playbook.investigation_type} value={playbook.investigation_type}>
              {playbook.investigation_type.replace(/_/g, " ")}
            </option>
          ))}
        </select>
      </Field>

      {chosen && (
        <div className="rounded border border-slate-800 bg-slate-950 p-3 text-xs">
          <p className="text-slate-300">{chosen.summary}</p>
          {/*
            Which agents a playbook runs is shown before it starts. Routing is
            declared, not chosen by a model — so what this will touch is
            knowable in advance and identical on every run.
          */}
          <p className="mt-2 text-slate-500">
            Runs: <span className="text-slate-400">{chosen.agents.join(", ")}</span>
          </p>
        </div>
      )}

      <Field label="Title (optional)">
        <input
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="Ransomware on FINANCE-01"
          className={inputClass}
        />
      </Field>

      <label className="flex items-center gap-2 text-sm text-slate-300">
        <input
          type="checkbox"
          checked={start}
          onChange={(e) => setStart(e.target.checked)}
          className="rounded border-slate-600 bg-slate-900"
        />
        Start immediately
      </label>

      <p className="flex items-start gap-2 rounded border border-slate-800 bg-slate-950 p-2 text-xs text-slate-400">
        <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
        <span>
          Investigations only look. Anything they find that warrants a change to an endpoint
          becomes an approval request for a person to decide.
        </span>
      </p>

      {create.isError && <ErrorBanner error={create.error as Error} />}

      <div className="flex justify-end gap-2">
        <button onClick={onClose} className="rounded px-3 py-1.5 text-sm text-slate-400">
          Cancel
        </button>
        <button
          onClick={() => create.mutate()}
          disabled={!type || create.isPending}
          className="inline-flex items-center gap-1.5 rounded bg-sky-700 px-3 py-1.5 text-sm text-white hover:bg-sky-600 disabled:opacity-40"
        >
          {create.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
          {start ? "Start" : "Plan"}
        </button>
      </div>
    </Dialog>
  );
}
