import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  Brain,
  ChevronDown,
  ChevronRight,
  Clock,
  Info,
  Loader2,
  ShieldCheck,
  Siren,
} from "lucide-react";

import { SeverityBadge } from "../../components/Severity";
import { formatDateTime } from "../../components/ui";
import { ApiError, api } from "../../services/api";
import type { IncidentCluster, IncidentReviewResult } from "../../types";

const WINDOWS = [
  { days: 1, label: "24h" },
  { days: 7, label: "7d" },
  { days: 30, label: "30d" },
  { days: 90, label: "90d" },
];

export default function IncidentsPage() {
  const [days, setDays] = useState(7);

  const incidents = useQuery({
    queryKey: ["incidents", days],
    queryFn: () => api.listIncidents(days),
    refetchInterval: 30_000,
  });

  // The incident-response agent's cross-incident review — read-only analysis
  // run on demand (it dispatches an agent, so it is not polled).
  const review = useMutation({
    mutationFn: () => api.reviewIncidents(days),
  });

  const data = incidents.data;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
            <Siren className="h-5 w-5 text-sky-400" /> Incident Response Center
          </h1>
          <p className="text-sm text-slate-400">
            Findings reconstructed into incidents — what happened together, what followed, and
            whether it was contained.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => review.mutate()}
            disabled={review.isPending}
            title="Run the incident-response agent across these incidents (read-only)"
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {review.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Brain className="h-3.5 w-3.5" />}
            AI Incident Review
          </button>
          <div className="flex items-center gap-1 rounded border border-slate-800 bg-slate-900 p-1">
            {WINDOWS.map((w) => (
              <button
                key={w.days}
                onClick={() => setDays(w.days)}
                className={`rounded px-2.5 py-1 text-xs ${
                  days === w.days ? "bg-slate-700 text-slate-100" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {w.label}
              </button>
            ))}
          </div>
        </div>
      </header>

      {review.isError && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(review.error as ApiError).message}
        </p>
      )}
      {review.data && <IncidentReview result={review.data} onDismiss={() => review.reset()} />}

      {data && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <SummaryTile label="Incidents" value={data.incident_count} />
          <SummaryTile
            label="Uncontained"
            value={data.uncontained}
            tone={data.uncontained > 0 ? "danger" : "good"}
          />
          <SummaryTile label="Window" value={`${data.window_days}d`} />
          <SummaryTile label="Contained" value={data.incident_count - data.uncontained} tone="good" />
        </div>
      )}

      {incidents.isError && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(incidents.error as Error).message}
        </p>
      )}
      {incidents.isLoading && (
        <p className="flex items-center gap-2 text-sm text-slate-500">
          <Loader2 className="h-4 w-4 animate-spin" /> Reconstructing incidents…
        </p>
      )}

      {data && data.incidents.length === 0 && !incidents.isLoading && (
        <div className="rounded-lg border border-dashed border-slate-800 py-12 text-center">
          <ShieldCheck className="mx-auto mb-2 h-8 w-8 text-slate-600" />
          <p className="text-sm text-slate-500">No incidents in this window.</p>
        </div>
      )}

      <div className="space-y-3">
        {data?.incidents.map((incident, index) => (
          <IncidentCard key={`${incident.started_at}-${index}`} incident={incident} />
        ))}
      </div>

      {data && (
        <p className="flex items-start gap-2 rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" /> {data.note}
        </p>
      )}
    </div>
  );
}

// The incident-response agent's cross-incident analysis. Every finding is the
// agent's output over recorded incidents — patterns a severity-sorted queue
// cannot show. Read-only; nothing was changed.
function IncidentReview({ result, onDismiss }: { result: IncidentReviewResult; onDismiss: () => void }) {
  return (
    <section className="space-y-3 rounded-lg border border-sky-900/50 bg-slate-900 p-4">
      <div className="flex items-center justify-between">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Brain className="h-4 w-4 text-sky-400" /> AI Incident Review
        </h2>
        <div className="flex items-center gap-3 text-xs text-slate-500">
          <span>{result.incidents_reviewed} reviewed · {result.findings_count} pattern(s) · {result.window_days}d</span>
          <button onClick={onDismiss} className="text-slate-500 hover:text-slate-300">Dismiss</button>
        </div>
      </div>
      {result.findings.length === 0 ? (
        <p className="flex items-center gap-2 text-sm text-slate-400">
          <ShieldCheck className="h-4 w-4 text-emerald-400" /> No cross-incident patterns flagged in this window.
        </p>
      ) : (
        <div className="space-y-2">
          {result.findings.map((f, i) => (
            <article key={i} className="rounded border border-slate-800 bg-slate-950 p-3">
              <div className="flex items-start gap-2">
                <SeverityBadge value={f.severity} />
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium text-slate-100">{f.title}</p>
                  <p className="mt-0.5 text-xs text-slate-400">{f.description}</p>
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-600">
                    <span>{f.finding_type}</span>
                    <span>· confidence {(f.confidence_score * 100).toFixed(0)}%</span>
                    {f.asset_path && <span className="font-mono">· {f.asset_path}</span>}
                    {f.tags.map((t) => (
                      <span key={t} className="rounded bg-slate-800 px-1 py-0.5 text-slate-400">{t}</span>
                    ))}
                  </div>
                </div>
              </div>
            </article>
          ))}
        </div>
      )}
    </section>
  );
}

function SummaryTile({
  label,
  value,
  tone = "neutral",
}: {
  label: string;
  value: number | string;
  tone?: "neutral" | "good" | "danger";
}) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100",
    good: "text-emerald-400",
    danger: "text-red-400",
  };
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
      <p className="text-[11px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 text-xl font-semibold tabular-nums ${toneStyle[tone]}`}>{value}</p>
    </div>
  );
}

function IncidentCard({ incident }: { incident: IncidentCluster }) {
  const [open, setOpen] = useState(false);

  return (
    <article className="rounded-lg border border-slate-800 bg-slate-900">
      <button
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-start gap-3 p-4 text-left hover:bg-slate-900/60"
      >
        {open ? (
          <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
        ) : (
          <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
        )}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <SeverityBadge value={incident.highest_severity} />
            <span className="text-sm font-medium text-slate-100">
              {incident.finding_count} finding{incident.finding_count === 1 ? "" : "s"}
            </span>
            {incident.contained ? (
              <span className="inline-flex items-center gap-1 rounded border border-emerald-800 bg-emerald-950 px-1.5 py-0.5 text-xs text-emerald-300">
                <ShieldCheck className="h-3 w-3" /> Contained
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 rounded border border-red-800 bg-red-950 px-1.5 py-0.5 text-xs text-red-300">
                <AlertTriangle className="h-3 w-3" /> Uncontained
              </span>
            )}
          </div>
          <p className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
            <span>{formatDateTime(incident.started_at)}</span>
            <span className="inline-flex items-center gap-1">
              <Clock className="h-3 w-3" /> dwell {incident.dwell_time_hours}h
            </span>
            <span>risk {incident.risk_score.toFixed(0)}</span>
            {incident.assets.length > 0 && <span>{incident.assets.length} asset(s)</span>}
          </p>
        </div>
      </button>

      {open && (
        <div className="space-y-4 border-t border-slate-800 p-4">
          {incident.containment_action && (
            <p className="rounded border border-emerald-900 bg-emerald-950/40 p-2 text-xs text-emerald-300">
              Containment: {incident.containment_action}
              {incident.contained_at && ` · ${formatDateTime(incident.contained_at)}`}
            </p>
          )}

          {incident.assets.length > 0 && (
            <Detail label="Affected assets">
              <div className="flex flex-wrap gap-1">
                {incident.assets.map((asset) => (
                  <span
                    key={asset}
                    className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300"
                  >
                    {asset}
                  </span>
                ))}
              </div>
            </Detail>
          )}

          {incident.techniques.length > 0 && (
            <Detail label="MITRE techniques">
              <div className="flex flex-wrap gap-1">
                {incident.techniques.map((t) => (
                  <span key={t} className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
                    {t}
                  </span>
                ))}
              </div>
            </Detail>
          )}

          <Detail label="Timeline">
            <ol className="space-y-2 border-l border-slate-800 pl-3">
              {incident.timeline.map((entry, i) => (
                <li key={i} className="relative">
                  <span className="absolute -left-[15px] top-1 h-2 w-2 rounded-full bg-sky-500" />
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-slate-800 px-1 py-0.5 text-[10px] uppercase tracking-wide text-slate-500">
                      {entry.kind}
                    </span>
                    <span className="text-xs text-slate-200">{entry.summary}</span>
                  </div>
                  <p className="text-[11px] text-slate-600">
                    {formatDateTime(entry.at)}
                    {entry.actor && ` · ${entry.actor}`}
                  </p>
                </li>
              ))}
              {incident.timeline.length === 0 && (
                <li className="text-xs text-slate-600">No timeline entries recorded.</li>
              )}
            </ol>
          </Detail>
        </div>
      )}
    </article>
  );
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <p className="mb-1.5 text-xs font-semibold text-slate-400">{label}</p>
      {children}
    </div>
  );
}
