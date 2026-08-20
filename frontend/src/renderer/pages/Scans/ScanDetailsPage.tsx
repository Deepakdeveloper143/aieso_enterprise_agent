import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronRight,
  Clock,
  Code2,
  Loader2,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { ApiError, api } from "../../services/api";
import type { ScanDetail, ScanFinding } from "../../types";

// The statuses the backend actually records for a scan.
const RUNNING_STATES = new Set(["running", "pending", "queued"]);

export default function ScanDetailsPage() {
  const { scanId = "" } = useParams();
  const navigate = useNavigate();
  const [showRaw, setShowRaw] = useState(false);

  const scan = useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => api.getScan(scanId),
    enabled: !!scanId,
    // Live scans refresh from the real backend state — no fabricated progress.
    refetchInterval: (q) =>
      q.state.data && RUNNING_STATES.has(q.state.data.status) ? 4000 : false,
  });

  if (scan.isLoading) {
    return (
      <div className="flex items-center justify-center py-20 text-sm text-slate-400">
        <Loader2 className="mr-2 h-4 w-4 animate-spin" /> Loading scan details…
      </div>
    );
  }

  if (scan.isError) {
    const notFound = scan.error instanceof ApiError && scan.error.status === 404;
    return (
      <div className="space-y-4">
        <BackLink onClick={() => navigate("/scans")} />
        <div role="alert" className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-4 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" />
          {notFound
            ? "That scan does not exist, or you are not authorized to view it."
            : scan.error instanceof Error
              ? scan.error.message
              : "Could not load the scan."}
        </div>
      </div>
    );
  }

  const d = scan.data as ScanDetail;
  const running = RUNNING_STATES.has(d.status);

  return (
    <div className="space-y-6">
      <BackLink onClick={() => navigate("/scans")} />

      {/* Header */}
      <header className="rounded-lg border border-slate-800 bg-slate-900 p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold capitalize text-slate-100">
              {d.agent_type} scan · <span className="text-slate-400">{d.scan_type}</span>
            </h1>
            <p className="mt-1 font-mono text-xs text-slate-500">{d.scan_id}</p>
          </div>
          <StatusBadge status={d.status} />
        </div>

        <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-2 text-xs sm:grid-cols-3 lg:grid-cols-4">
          <Meta label="Started" value={fmt(d.started_at)} />
          <Meta label="Completed" value={running ? "in progress" : fmt(d.completed_at)} />
          <Meta label="Duration" value={d.duration_seconds != null ? `${d.duration_seconds}s` : "NOT AVAILABLE"} />
          <Meta label="Requested by" value={d.requested_by ? d.requested_by.email : "NOT AVAILABLE"} />
          <Meta
            label="Target"
            value={
              d.target.kind === "device"
                ? d.target.device_hostname ?? d.target.device_id
                : "Organization-wide"
            }
          />
          <Meta label="Correlation ID" value={d.correlation_id ?? "NOT AVAILABLE"} mono />
        </dl>
      </header>

      {/* Failure / running banners */}
      {d.status === "failed" && (
        <section className="rounded-lg border border-red-900 bg-red-950/50 p-4">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-red-200">
            <XCircle className="h-4 w-4" /> Scan failed
          </h2>
          <dl className="mt-2 grid grid-cols-1 gap-1 text-xs sm:grid-cols-2">
            <Meta label="Failed agent" value={d.agent_type} />
            <Meta label="Timestamp" value={fmt(d.completed_at ?? d.started_at)} />
          </dl>
          <p className="mt-2 text-xs text-red-300">
            <span className="text-red-200">Reason:</span> {d.error_message ?? "NOT AVAILABLE"}
          </p>
        </section>
      )}
      {running && (
        <section className="rounded-lg border border-sky-900 bg-sky-950/40 p-4 text-sm text-sky-200">
          <span className="inline-flex items-center gap-2">
            <Loader2 className="h-4 w-4 animate-spin" /> This scan is {d.status}. Final result: waiting for completion.
          </span>
        </section>
      )}

      {/* Severity summary — from the scan's own stored counters only */}
      <section>
        <SectionTitle>Summary</SectionTitle>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <SevTile label="Critical" value={d.summary.critical} tone="critical" />
          <SevTile label="High" value={d.summary.high} tone="high" />
          <SevTile label="Medium" value={d.summary.medium} tone="medium" />
          <SevTile label="Low" value={d.summary.low} tone="low" />
          <SevTile label="Findings" value={d.summary.findings_count} tone="neutral" />
          <SevTile label="Approvals" value={d.summary.approvals_pending} tone="approval" />
        </div>
        {d.summary.findings_linked < d.summary.findings_count && (
          <p className="mt-2 text-[11px] text-slate-500">
            {d.summary.findings_linked} of {d.summary.findings_count} findings are shown below; the
            remainder were recurring detections already attributed to an earlier scan.
          </p>
        )}
      </section>

      {/* Agent execution — the real agent(s) that ran, never the global registry */}
      <section>
        <SectionTitle>Agent Execution</SectionTitle>
        <div className="overflow-hidden rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-4 py-2">Agent</th>
                <th className="px-4 py-2">Status</th>
                <th className="px-4 py-2">Findings</th>
                <th className="px-4 py-2">Error</th>
              </tr>
            </thead>
            <tbody>
              {d.agents.map((a) => (
                <tr key={a.agent} className="border-b border-slate-900 last:border-0">
                  <td className="px-4 py-2 capitalize text-slate-200">{a.agent}</td>
                  <td className="px-4 py-2"><StatusBadge status={a.status} small /></td>
                  <td className="px-4 py-2 tabular-nums text-slate-300">{a.findings}</td>
                  <td className="px-4 py-2 text-xs text-red-300">{a.error ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Findings — scan-scoped, with real deep links */}
      <section>
        <SectionTitle>
          Findings
          {d.summary.approvals_pending > 0 && (
            <Link
              to="/approvals"
              className="ml-3 inline-flex items-center gap-1 rounded border border-purple-800 bg-purple-950/50 px-2 py-0.5 text-[11px] font-normal text-purple-300 hover:bg-purple-900/50"
            >
              <Clock className="h-3 w-3" /> {d.summary.approvals_pending} pending approval
              {d.summary.approvals_pending === 1 ? "" : "s"} — View Approvals
            </Link>
          )}
        </SectionTitle>
        {d.findings.length === 0 ? (
          <p className="rounded-lg border border-slate-800 bg-slate-900 p-4 text-sm text-slate-500">
            {running
              ? "No findings recorded yet — the scan is still running."
              : "This scan produced no new findings."}
          </p>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-2">Severity</th>
                  <th className="px-4 py-2">Title</th>
                  <th className="px-4 py-2">Type</th>
                  <th className="px-4 py-2">Asset</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {d.findings.map((f) => (
                  <FindingRow key={f.id} f={f} />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Raw result for audit/debugging */}
      <section>
        <button
          onClick={() => setShowRaw((v) => !v)}
          className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          <Code2 className="h-3.5 w-3.5" /> {showRaw ? "Hide" : "Show"} Raw Result
        </button>
        {showRaw && (
          <pre className="mt-2 max-h-96 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-4 text-xs text-slate-300">
            {JSON.stringify(d, null, 2)}
          </pre>
        )}
      </section>
    </div>
  );
}

function FindingRow({ f }: { f: ScanFinding }) {
  return (
    <tr className="border-b border-slate-900 last:border-0 hover:bg-slate-900/50">
      <td className="px-4 py-2"><SeverityPill severity={f.severity} /></td>
      <td className="px-4 py-2 text-slate-200">{f.title}</td>
      <td className="px-4 py-2 text-slate-400">{f.finding_type}</td>
      <td className="px-4 py-2 font-mono text-xs text-slate-500">{f.asset_path ?? "—"}</td>
      <td className="px-4 py-2 text-slate-400">{f.remediation_status}</td>
      <td className="px-4 py-2">
        <Link
          to={`/findings/${f.id}`}
          className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300"
        >
          View Finding <ChevronRight className="h-3 w-3" />
        </Link>
      </td>
    </tr>
  );
}

function BackLink({ onClick }: { onClick: () => void }) {
  return (
    <button onClick={onClick} className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200">
      <ArrowLeft className="h-3.5 w-3.5" /> Back to Scans
    </button>
  );
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <h2 className="mb-3 flex items-center text-sm font-semibold text-slate-200">{children}</h2>;
}

function Meta({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  const na = value === "NOT AVAILABLE";
  return (
    <div>
      <dt className="text-[11px] uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className={`mt-0.5 ${mono ? "font-mono " : ""}${na ? "text-slate-600" : "text-slate-200"}`}>{value}</dd>
    </div>
  );
}

const SEV_TILE: Record<string, string> = {
  critical: "border-red-900 bg-red-950/40 text-red-300",
  high: "border-orange-900 bg-orange-950/40 text-orange-300",
  medium: "border-amber-900 bg-amber-950/40 text-amber-300",
  low: "border-sky-900 bg-sky-950/40 text-sky-300",
  neutral: "border-slate-800 bg-slate-950 text-slate-200",
  approval: "border-purple-900 bg-purple-950/40 text-purple-300",
};

function SevTile({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className={`rounded border p-3 ${SEV_TILE[tone] ?? SEV_TILE.neutral}`}>
      <div className="text-[11px] uppercase tracking-wide opacity-80">{label}</div>
      <div className="mt-1 text-lg font-semibold tabular-nums">{value}</div>
    </div>
  );
}

const SEV_PILL: Record<string, string> = {
  critical: "bg-red-950 text-red-300 border-red-800",
  high: "bg-orange-950 text-orange-300 border-orange-800",
  medium: "bg-amber-950 text-amber-300 border-amber-800",
  low: "bg-sky-950 text-sky-300 border-sky-800",
  informational: "bg-slate-950 text-slate-300 border-slate-800",
};

function SeverityPill({ severity }: { severity: string }) {
  return (
    <span className={`inline-flex rounded border px-2 py-0.5 text-xs capitalize ${SEV_PILL[severity] ?? SEV_PILL.informational}`}>
      {severity}
    </span>
  );
}

function StatusBadge({ status, small = false }: { status: string; small?: boolean }) {
  const styles: Record<string, string> = {
    completed: "bg-emerald-950 text-emerald-300 border-emerald-800",
    running: "bg-sky-950 text-sky-300 border-sky-800",
    queued: "bg-amber-950 text-amber-300 border-amber-800",
    pending: "bg-amber-950 text-amber-300 border-amber-800",
    failed: "bg-red-950 text-red-300 border-red-800",
    cancelled: "bg-slate-950 text-slate-400 border-slate-700",
    partial: "bg-orange-950 text-orange-300 border-orange-800",
    blocked: "bg-orange-950 text-orange-300 border-orange-800",
  };
  const Icon =
    status === "completed" ? CheckCircle2
      : status === "failed" ? XCircle
        : status === "running" || status === "pending" || status === "queued" ? Loader2
          : ShieldAlert;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 ${small ? "text-[11px]" : "text-xs"} uppercase tracking-wide ${
        styles[status] ?? "bg-slate-950 text-slate-300 border-slate-800"
      }`}
    >
      <Icon className={`h-3 w-3 ${status === "running" ? "animate-spin" : ""}`} /> {status}
    </span>
  );
}

function fmt(iso: string | null): string {
  return iso ? new Date(iso).toLocaleString() : "NOT AVAILABLE";
}
