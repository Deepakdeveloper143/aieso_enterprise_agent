import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  CircleDashed,
  ClipboardCheck,
  Cpu,
  Loader2,
  Siren,
  SkipForward,
  X,
} from "lucide-react";

import { SeverityBadge } from "./Severity";
import { api } from "../services/api";
import { useAuth } from "../store/auth";
import type { InvestigationStage, InvestigationTaskRecord } from "../types";

// The live view of one investigation, rendered inline in the Command Center so
// the whole "Scan my laptop" lifecycle — agents, findings, AI explanation,
// approval, history — is visible on one page. Every value is polled from the
// real investigation record; nothing is simulated. Approval and remediation are
// deliberately NOT performed here: they live in the approval workspace, which
// this links to, so the human-in-the-loop boundary is preserved.

const TERMINAL: InvestigationStage[] = ["completed", "failed", "cancelled", "escalated"];

const STAGE_LABEL: Record<string, string> = {
  created: "Created", planning: "Planning", queued: "Queued", investigating: "Investigating",
  correlating: "Correlating", assessing_risk: "Assessing risk", explaining: "Explaining",
  recommending: "Recommending", completed: "Completed", failed: "Failed",
  cancelled: "Cancelled", escalated: "Escalated",
};

function taskIcon(status: InvestigationTaskRecord["status"]) {
  if (status === "succeeded") return <CheckCircle2 className="h-4 w-4 text-emerald-400" />;
  if (status === "running") return <Loader2 className="h-4 w-4 animate-spin text-sky-400" />;
  if (status === "pending") return <CircleDashed className="h-4 w-4 text-slate-600" />;
  if (status === "skipped" || status === "cancelled") return <SkipForward className="h-4 w-4 text-slate-500" />;
  return <AlertTriangle className="h-4 w-4 text-red-400" />;
}

export function SecurityOperationPanel({ investigationId, onClose }: { investigationId: string; onClose: () => void }) {
  const navigate = useNavigate();
  const { has } = useAuth();

  const inv = useQuery({
    queryKey: ["investigations", investigationId],
    queryFn: () => api.getInvestigation(investigationId),
    // Poll while running; stop once terminal so a finished operation is not
    // queried forever.
    refetchInterval: (q) => (q.state.data && TERMINAL.includes(q.state.data.stage) ? false : 2500),
  });

  const d = inv.data;
  const running = d ? !TERMINAL.includes(d.stage) : true;

  return (
    <section className="space-y-4 rounded-lg border border-sky-900/50 bg-slate-900 p-4">
      <div className="flex items-start justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Cpu className="h-4 w-4 text-sky-400" /> Security Operation
          </h2>
          <p className="text-xs text-slate-500">{d?.title ?? "Starting…"}</p>
        </div>
        <div className="flex items-center gap-2">
          {d && (
            <span className={`rounded border px-2 py-0.5 text-xs ${
              d.stage === "completed" ? "border-emerald-800 bg-emerald-950 text-emerald-300"
              : d.stage === "failed" ? "border-red-800 bg-red-950 text-red-300"
              : running ? "border-sky-800 bg-sky-950 text-sky-300"
              : "border-slate-700 bg-slate-800 text-slate-300"
            }`}>
              {running && <Loader2 className="mr-1 inline h-3 w-3 animate-spin" />}
              {STAGE_LABEL[d.stage] ?? d.stage}
            </span>
          )}
          <button onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {inv.isError && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-2 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(inv.error as Error).message}
        </p>
      )}
      {inv.isLoading && (
        <p className="flex items-center gap-2 text-sm text-slate-500"><Loader2 className="h-4 w-4 animate-spin" /> Loading operation…</p>
      )}

      {d && (
        <>
          {/* Supervisor → agents (real task states) */}
          <div className="rounded border border-slate-800 bg-slate-950 p-3">
            <p className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-slate-400">
              <Cpu className="h-3.5 w-3.5" /> Supervisor
            </p>
            <div className="ml-2 space-y-1.5 border-l border-slate-800 pl-3">
              {d.tasks.map((t) => (
                <div key={t.task_key} className="flex items-center gap-2 text-xs">
                  {taskIcon(t.status)}
                  <span className="text-slate-200">{t.agent_type}</span>
                  {t.optional && <span className="rounded border border-slate-700 px-1 text-[10px] text-slate-500">optional</span>}
                  <span className="ml-auto text-slate-500">{t.status}</span>
                  {t.findings_count > 0 && <span className="text-slate-400">{t.findings_count} findings</span>}
                  {t.error && <span className="text-red-400">{t.error}</span>}
                </div>
              ))}
              {d.tasks.length === 0 && <p className="text-xs text-slate-600">Planning agents…</p>}
            </div>
          </div>

          {/* Findings summary */}
          <div className="rounded border border-slate-800 bg-slate-950 p-3">
            <div className="flex items-center justify-between">
              <p className="flex items-center gap-1.5 text-xs font-semibold text-slate-400">
                <Siren className="h-3.5 w-3.5" /> Findings
              </p>
              {d.findings_total > 0 && (
                <button onClick={() => navigate("/findings")} className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300">
                  Open Findings <ChevronRight className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            {d.findings_total > 0 ? (
              <div className="mt-2 flex flex-wrap items-center gap-3 text-xs">
                <span className="text-slate-200">{d.findings_total} finding(s)</span>
                {d.highest_severity && <SeverityBadge value={d.highest_severity} />}
                <span className="text-slate-500">risk {d.risk_score.toFixed(0)}</span>
                {d.correlation_count > 0 && <span className="text-slate-500">{d.correlation_count} corroborated</span>}
              </div>
            ) : (
              <p className="mt-1 text-xs text-slate-500">
                {running ? "Scanning…" : "No findings detected."}
              </p>
            )}
          </div>

          {/* AI explanation (Groq), honest provenance */}
          {d.explanation && (
            <div className="rounded border border-slate-800 bg-slate-950 p-3">
              <p className="mb-1 text-xs font-semibold text-slate-400">AI Security Explanation</p>
              <p className="whitespace-pre-wrap text-sm text-slate-300">{d.explanation}</p>
              <p className="mt-1 text-[11px] text-slate-600">
                {d.explanation_ai_generated
                  ? "Wording generated by a model. Every figure is computed from agent output."
                  : "Written from agent output. No model was involved."}
              </p>
            </div>
          )}

          {/* Recommendations */}
          {d.recommendations.length > 0 && (
            <div className="rounded border border-slate-800 bg-slate-950 p-3">
              <p className="mb-2 text-xs font-semibold text-slate-400">Recommended next actions</p>
              <div className="space-y-2">
                {d.recommendations.map((r, i) => (
                  <div key={i} className="text-xs">
                    <div className="flex items-center gap-2">
                      <SeverityBadge value={r.priority} />
                      <span className="text-slate-200">{r.action}</span>
                    </div>
                    <p className="mt-0.5 text-slate-500">{r.rationale}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Human approval boundary */}
          {d.approvals_raised > 0 && (
            <div className="flex items-center justify-between rounded border border-amber-900 bg-amber-950/40 p-3">
              <p className="flex items-center gap-1.5 text-xs text-amber-200">
                <ClipboardCheck className="h-3.5 w-3.5" /> {d.approvals_raised} action(s) require human approval before anything changes.
              </p>
              {has("approval:read") && (
                <button onClick={() => navigate("/approvals")} className="rounded border border-amber-800 bg-amber-950 px-2.5 py-1 text-xs text-amber-200 hover:bg-amber-900">
                  Review approvals
                </button>
              )}
            </div>
          )}

          {/* History timeline */}
          <div className="rounded border border-slate-800 bg-slate-950 p-3">
            <p className="mb-2 text-xs font-semibold text-slate-400">Security History</p>
            <ol className="space-y-1.5 border-l border-slate-800 pl-3">
              {d.timeline.map((e, i) => (
                <li key={i} className="relative text-xs">
                  <span className="absolute -left-[15px] top-1 h-2 w-2 rounded-full bg-sky-500" />
                  <span className="text-slate-300">{STAGE_LABEL[e.to_stage] ?? e.to_stage}</span>
                  {e.at && <span className="ml-2 text-slate-600">{new Date(e.at).toLocaleTimeString()}</span>}
                </li>
              ))}
              {d.timeline.length === 0 && <li className="text-xs text-slate-600">No transitions yet.</li>}
            </ol>
            <button onClick={() => navigate(`/investigations/${investigationId}`)} className="mt-2 inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300">
              Open full investigation <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </>
      )}
    </section>
  );
}
