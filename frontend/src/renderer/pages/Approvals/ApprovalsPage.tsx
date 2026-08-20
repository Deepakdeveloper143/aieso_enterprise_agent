import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Inbox, Loader2, XCircle, Clock, Shield, AlertCircle, ArrowRight, FileText, Settings, Play, UserCheck } from "lucide-react";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";

import { SeverityBadge } from "../../components/Severity";
import { RiskGauge } from "../../components/RiskGauge";
import { ApiError, api } from "../../services/api";
import type { ApprovalRequest } from "../../types";

const REJECTION_MIN_LENGTH = 10;

const WORKFLOW_STAGES = [
  { id: "detected", label: "Detected", icon: AlertCircle },
  { id: "analyzed", label: "Analyzed", icon: Settings },
  { id: "pending", label: "Pending Approval", icon: Clock },
  { id: "decided", label: "Decision Made", icon: UserCheck },
  { id: "remediating", label: "Remediating", icon: Play },
  { id: "verifying", label: "Verifying", icon: Shield },
  { id: "resolved", label: "Resolved", icon: CheckCircle2 },
];

export default function ApprovalsPage() {
  const navigate = useNavigate();
  // The open request lives in the URL: /approvals/{id} deep-links straight to
  // it, so a link in a notification or the palette opens the exact decision.
  const { id: selectedId } = useParams<{ id?: string }>();
  const [statusFilter, setStatusFilter] = useState("pending");

  const queue = useQuery({
    queryKey: ["approvals", statusFilter],
    queryFn: () => api.listApprovals(statusFilter),
    refetchInterval: 15_000,
  });

  return (
    <div className="grid h-full grid-cols-1 gap-6 lg:grid-cols-[minmax(0,450px)_minmax(0,1fr)]">
      <section className="flex min-h-0 flex-col">
        <header className="mb-4 flex items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-semibold text-slate-100">Approval Center</h1>
            <p className="text-sm text-slate-400">
              Human-in-the-loop security decisions. Nothing is applied to an endpoint until approved.
            </p>
          </div>
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              navigate("/approvals");
            }}
            className="rounded border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="pending">Pending</option>
            <option value="approved">Approved</option>
            <option value="rejected">Rejected</option>
            <option value="expired">Expired</option>
            <option value="all">All</option>
          </select>
        </header>

        {/* Stats Bar */}
        {queue.data && (
          <div className="mb-4 grid grid-cols-4 gap-2">
            <StatCard label="Pending" value={queue.data.approvals.filter(a => a.status === 'pending').length} color="amber" />
            <StatCard label="Approved" value={queue.data.approvals.filter(a => a.status === 'approved').length} color="emerald" />
            <StatCard label="Rejected" value={queue.data.approvals.filter(a => a.status === 'rejected').length} color="red" />
            <StatCard label="Total" value={queue.data.total} color="slate" />
          </div>
        )}

        <div className="min-h-0 flex-1 overflow-y-auto rounded-lg border border-slate-800">
          {queue.isLoading && <Centered><Loader2 className="h-5 w-5 animate-spin" /> Loading…</Centered>}
          {queue.isError && (
            <Centered>
              <AlertTriangle className="h-5 w-5 text-red-400" />
              {(queue.error as Error).message}
            </Centered>
          )}
          {queue.data?.approvals.length === 0 && (
            <Centered>
              <Inbox className="h-5 w-5" />
              {statusFilter === "pending"
                ? "Nothing awaiting a decision."
                : `No ${statusFilter} requests.`}
            </Centered>
          )}

          <ul>
            {queue.data?.approvals.map((approval) => (
              <QueueRow
                key={approval.id}
                approval={approval}
                selected={approval.id === selectedId}
                onSelect={() => navigate(`/approvals/${approval.id}`)}
              />
            ))}
          </ul>
        </div>
      </section>

      <section className="min-h-0 overflow-y-auto">
        {selectedId ? (
          <ApprovalDetailPanel id={selectedId} onDecided={() => navigate("/approvals")} />
        ) : (
          <div className="flex h-full flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
            <FileText className="h-8 w-8 mb-2 text-slate-600" />
            Select a request to review the evidence and decide.
          </div>
        )}
      </section>
    </div>
  );
}

function StatCard({ label, value, color }: { label: string; value: number; color: "emerald" | "red" | "amber" | "slate" }) {
  const colors = {
    emerald: "border-emerald-800 bg-emerald-950 text-emerald-300",
    red: "border-red-800 bg-red-950 text-red-300",
    amber: "border-amber-800 bg-amber-950 text-amber-300",
    slate: "border-slate-800 bg-slate-950 text-slate-300",
  };

  return (
    <div className={`rounded border p-3 ${colors[color]}`}>
      <dt className="text-xs uppercase tracking-wide opacity-80">{label}</dt>
      <dd className="mt-1 text-lg font-semibold tabular-nums">{value}</dd>
    </div>
  );
}

function Centered({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-center gap-2 p-8 text-sm text-slate-500">{children}</div>
  );
}

function QueueRow({
  approval,
  selected,
  onSelect,
}: {
  approval: ApprovalRequest;
  selected: boolean;
  onSelect: () => void;
}) {
  const timeUntilExpiry = approval.expires_at 
    ? Math.max(0, new Date(approval.expires_at).getTime() - new Date().getTime())
    : null;
  
  const hoursUntilExpiry = timeUntilExpiry ? Math.floor(timeUntilExpiry / (1000 * 60 * 60)) : null;
  const isExpiringSoon = hoursUntilExpiry !== null && hoursUntilExpiry < 6;

  return (
    <li>
      <button
        onClick={onSelect}
        aria-current={selected}
        className={`flex w-full flex-col gap-2 border-b border-slate-800 p-4 text-left hover:bg-slate-900 transition-colors ${
          selected ? "bg-slate-900" : ""
        }`}
      >
        <div className="flex items-start justify-between gap-2">
          <div className="flex items-start gap-2 min-w-0 flex-1">
            <SeverityBadge value={approval.risk_level} />
            <span className="text-sm text-slate-200 font-medium">{approval.title}</span>
          </div>
          {approval.is_expired && (
            <span className="shrink-0 text-xs text-red-400 border border-red-800 bg-red-950 px-2 py-0.5 rounded">
              Expired
            </span>
          )}
        </div>
        
        <p className="text-xs text-slate-500 line-clamp-2">{approval.description}</p>
        
        <div className="flex items-center justify-between gap-3 text-xs text-slate-500">
          <div className="flex items-center gap-2">
            <Clock className="h-3 w-3" />
            <span>{new Date(approval.created_at).toLocaleString()}</span>
          </div>
          {approval.status !== "pending" && (
            <span className="uppercase tracking-wide px-2 py-0.5 rounded bg-slate-800 text-slate-300">
              {approval.status}
            </span>
          )}
          {isExpiringSoon && !approval.is_expired && (
            <span className="text-amber-400">
              Expires in {hoursUntilExpiry}h
            </span>
          )}
        </div>
      </button>
    </li>
  );
}

function ApprovalDetailPanel({ id, onDecided }: { id: string; onDecided: () => void }) {
  const queryClient = useQueryClient();
  const [notes, setNotes] = useState("");
  const [rejectReason, setRejectReason] = useState("");
  const [mode, setMode] = useState<"idle" | "rejecting">("idle");
  const [actionError, setActionError] = useState<string | null>(null);

  const detail = useQuery({ queryKey: ["approval", id], queryFn: () => api.getApproval(id) });

  const settle = () => {
    void queryClient.invalidateQueries({ queryKey: ["approvals"] });
    void queryClient.invalidateQueries({ queryKey: ["approval", id] });
    onDecided();
  };

  const approve = useMutation({
    mutationFn: () => api.approve(id, notes.trim() || undefined),
    onSuccess: settle,
    onError: (err) => setActionError(err instanceof Error ? err.message : "Could not approve."),
  });

  const reject = useMutation({
    mutationFn: () => api.reject(id, rejectReason.trim()),
    onSuccess: settle,
    onError: (err) => setActionError(err instanceof Error ? err.message : "Could not reject."),
  });

  if (detail.isLoading) return <Centered><Loader2 className="h-5 w-5 animate-spin" /> Loading…</Centered>;
  if (detail.isError) {
    const err = detail.error as ApiError;
    return (
      <Centered>
        <AlertTriangle className="h-5 w-5 text-red-400" />
        {err.status === 404 ? "This request is not available to your account." : err.message}
      </Centered>
    );
  }

  const approval = detail.data!;
  const busy = approve.isPending || reject.isPending;
  const decided = approval.status !== "pending";

  // Determine current workflow stage
  const currentStage = decided 
    ? approval.status === "approved" ? "decided" : "rejected"
    : "pending";

  return (
    <article className="space-y-5 rounded-lg border border-slate-800 bg-slate-900 p-5">
      <header className="space-y-3">
        <div className="flex items-start justify-between">
          <div className="flex items-start gap-3">
            <SeverityBadge value={approval.risk_level} />
            <div className="min-w-0 flex-1">
              <h2 className="text-base font-semibold text-slate-100">{approval.title}</h2>
              <p className="text-sm text-slate-400 mt-1">{approval.description}</p>
            </div>
          </div>
          {approval.is_expired && (
            <span className="shrink-0 text-xs text-red-400 border border-red-800 bg-red-950 px-2 py-1 rounded">
              Expired
            </span>
          )}
        </div>
      </header>

      {/* Workflow Visualization */}
      <section className="rounded-lg border border-slate-800 bg-slate-950 p-4">
        <h3 className="text-sm font-semibold text-slate-200 mb-3">Approval Workflow</h3>
        <div className="flex items-center justify-between">
          {WORKFLOW_STAGES.map((stage, index) => {
            const StageIcon = stage.icon;
            const isCurrent = stage.id === currentStage;
            const isPast = WORKFLOW_STAGES.findIndex(s => s.id === currentStage) > index;
            
            return (
              <div key={stage.id} className="flex flex-col items-center gap-2 flex-1">
                <div className={`w-10 h-10 rounded-full flex items-center justify-center ${
                  isCurrent 
                    ? 'bg-sky-500 text-white ring-2 ring-sky-500 ring-offset-2 ring-offset-slate-950' 
                    : isPast 
                      ? 'bg-emerald-600 text-white' 
                      : 'bg-slate-800 text-slate-500'
                }`}>
                  {isPast ? (
                    <CheckCircle2 className="h-5 w-5" />
                  ) : (
                    <StageIcon className="h-5 w-5" />
                  )}
                </div>
                <span className={`text-xs text-center ${
                  isCurrent ? 'text-sky-400 font-medium' : isPast ? 'text-emerald-400' : 'text-slate-600'
                }`}>
                  {stage.label}
                </span>
                {index < WORKFLOW_STAGES.length - 1 && (
                  <ArrowRight className={`h-4 w-4 ${isPast ? 'text-emerald-400' : 'text-slate-700'}`} />
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* Finding Details */}
      {approval.finding && (
        <section className="rounded-lg border border-slate-800 bg-slate-950 p-4">
          <h3 className="text-sm font-semibold text-slate-200 mb-3">Finding Details</h3>
          <div className="grid grid-cols-2 gap-4">
            <DetailRow label="Type" value={approval.finding.finding_type} />
            <DetailRow label="Risk Score" value={`${approval.finding.risk_score.toFixed(0)}/100`} />
            <DetailRow label="Technique" value={approval.finding.mitre_technique ?? "—"} />
            <DetailRow label="Occurrences" value={String(approval.finding.occurrence_count)} />
          </div>
          {approval.finding.asset_path && (
            <DetailRow label="Asset" value={approval.finding.asset_path} fullWidth />
          )}
        </section>
      )}

      {/* Risk Assessment */}
      <section className="rounded-lg border border-slate-800 bg-slate-950 p-4">
        <h3 className="text-sm font-semibold text-slate-200 mb-3">Risk Assessment</h3>
        <div className="flex items-center gap-4">
          <RiskGauge 
            score={approval.finding?.risk_score || 50} 
            severity={approval.risk_level} 
          />
          <div className="flex-1">
            <div className="flex items-center gap-2 mb-2">
              <SeverityBadge value={approval.risk_level} />
              <span className="text-sm font-medium text-slate-200">Risk Level</span>
            </div>
            <p className="text-xs text-slate-500">
              This action requires approval because it may affect system security or stability.
            </p>
          </div>
        </div>
      </section>

      {/* Proposed Action */}
      <section>
        <h3 className="mb-2 text-sm font-semibold text-slate-200">Proposed Action</h3>
        <div className="rounded border border-slate-800 bg-slate-950 p-4">
          <pre className="overflow-x-auto whitespace-pre-wrap text-sm text-slate-300 font-mono">
            {approval.action_summary}
          </pre>
        </div>
      </section>

      {/* Rollback Plan */}
      {approval.recommendation?.rollback_plan && (
        <section>
          <h3 className="mb-2 text-sm font-semibold text-slate-200">Rollback Plan</h3>
          <div className="rounded border border-amber-900 bg-amber-950/50 p-4">
            <p className="text-sm text-amber-200">{approval.recommendation.rollback_plan}</p>
          </div>
        </section>
      )}

      {/* Status Messages */}
      {decided ? (
        <div className="rounded border border-slate-700 bg-slate-950 p-4">
          <div className="flex items-center gap-2">
            {approval.status === "approved" ? (
              <CheckCircle2 className="h-5 w-5 text-emerald-400" />
            ) : (
              <XCircle className="h-5 w-5 text-red-400" />
            )}
            <span className="text-sm">
              <strong className="text-slate-200">{approval.status}</strong>
              {approval.decided_at && ` on ${new Date(approval.decided_at).toLocaleString()}`}.
              {approval.decision_notes && ` — ${approval.decision_notes}`}
            </span>
          </div>
        </div>
      ) : approval.is_expired ? (
        <div className="flex items-start gap-2 rounded border border-amber-900 bg-amber-950 p-4 text-sm text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            This approval window closed
            {approval.expires_at && ` on ${new Date(approval.expires_at).toLocaleString()}`} and can
            no longer authorize remediation. The finding is still open — run a new scan to raise a
            fresh request. You can reject this one to clear it from the queue.
          </span>
        </div>
      ) : !approval.can_decide ? (
        <div className="flex items-start gap-2 rounded border border-amber-900 bg-amber-950 p-4 text-sm text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>
            Your role cannot approve a <strong>{approval.risk_level}</strong> risk action. A SOC
            manager or above must decide this one. You can still reject it — declining to act is
            always available.
          </span>
        </div>
      ) : null}

      {actionError && (
        <div role="alert" className="rounded border border-red-900 bg-red-950 px-4 py-3 text-sm text-red-300">
          {actionError}
        </div>
      )}

      {/* Decision Actions */}
      {!decided && (
        <div className="space-y-4 border-t border-slate-800 pt-4">
          {mode === "idle" ? (
            <>
              <div>
                <label htmlFor="notes" className="block text-sm font-medium text-slate-300 mb-2">
                  Decision notes <span className="text-slate-500">(optional, recorded in the audit log)</span>
                </label>
                <textarea
                  id="notes"
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
                  placeholder="Add context for future audit..."
                />
              </div>
              
              <div className="flex gap-3">
                <button
                  onClick={() => approve.mutate()}
                  disabled={busy || !approval.can_decide}
                  title={
                    approval.is_expired
                      ? "The approval window has closed"
                      : approval.can_decide
                        ? undefined
                        : "Requires a more senior role"
                  }
                  className="inline-flex items-center gap-2 rounded bg-emerald-600 px-6 py-3 text-sm font-medium text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                  {approve.isPending ? "Approving…" : "Approve Action"}
                </button>
                <button
                  onClick={() => { setMode("rejecting"); setActionError(null); }}
                  disabled={busy}
                  className="inline-flex items-center gap-2 rounded border border-slate-700 px-6 py-3 text-sm text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                >
                  <XCircle className="h-4 w-4" aria-hidden="true" />
                  Reject
                </button>
              </div>
              
              <div className="rounded border border-sky-900 bg-sky-950/50 p-3">
                <p className="text-xs text-sky-300">
                  <strong className="text-sky-200">Important:</strong> Approving authorizes the action; it does not run it. 
                  Execution is a separate, explicit step after approval.
                </p>
              </div>
            </>
          ) : (
            <>
              <div>
                <label htmlFor="reason" className="block text-sm font-medium text-slate-300 mb-2">
                  Why are you rejecting this action?
                </label>
                <textarea
                  id="reason"
                  rows={3}
                  value={rejectReason}
                  onChange={(e) => setRejectReason(e.target.value)}
                  placeholder="e.g. Deployed intentionally by IT for kiosk access"
                  className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
                />
                <p className="mt-2 text-xs text-slate-500">
                  At least {REJECTION_MIN_LENGTH} characters. The finding returns to the queue —
                  rejecting a fix does not resolve the underlying condition.
                </p>
              </div>
              
              <div className="flex gap-3">
                <button
                  onClick={() => reject.mutate()}
                  disabled={busy || rejectReason.trim().length < REJECTION_MIN_LENGTH}
                  className="rounded bg-red-700 px-6 py-3 text-sm font-medium text-white hover:bg-red-600 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  {reject.isPending ? "Rejecting…" : "Confirm Rejection"}
                </button>
                <button
                  onClick={() => setMode("idle")}
                  disabled={busy}
                  className="rounded border border-slate-700 px-6 py-3 text-sm text-slate-200 hover:bg-slate-800"
                >
                  Cancel
                </button>
              </div>
            </>
          )}
        </div>
      )}
    </article>
  );
}

function DetailRow({ label, value, fullWidth = false }: { label: string; value: string; fullWidth?: boolean }) {
  return (
    <div className={fullWidth ? "col-span-2" : ""}>
      <dt className="text-xs uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-0.5 truncate text-slate-200" title={value}>{value}</dd>
    </div>
  );
}
