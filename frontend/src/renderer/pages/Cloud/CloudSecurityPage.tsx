import { useNavigate } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  CheckCircle2,
  Cloud,
  Info,
  Loader2,
  Play,
  ShieldCheck,
  Siren,
  XCircle,
} from "lucide-react";

import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { CloudProviderStatus, ScanResult } from "../../types";

export default function CloudSecurityPage() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canScan = has("scan:run");

  const providers = useQuery({
    queryKey: ["cloud-providers"],
    queryFn: () => api.cloudProviders(),
    refetchInterval: 60_000,
  });

  const scan = useMutation({
    mutationFn: () => api.runScan("cloud_security", "full"),
  });

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <Cloud className="h-5 w-5 text-sky-400" /> Cloud Security
        </h1>
        <p className="text-sm text-slate-400">
          Read-only AWS and Azure posture. An unconfigured provider is reported as NOT CONFIGURED —
          never as clean. No cloud account is contacted to show readiness.
        </p>
      </header>

      {/* Provider readiness — real, network-free probe. */}
      <section className="space-y-3">
        {providers.isError && (
          <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
            <AlertTriangle className="h-4 w-4" /> {(providers.error as Error).message}
          </p>
        )}
        {providers.isLoading && (
          <p className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> Checking provider readiness…
          </p>
        )}
        <div className="grid gap-3 sm:grid-cols-2">
          {providers.data?.providers.map((p) => (
            <ProviderCard key={p.provider} status={p} />
          ))}
        </div>
      </section>

      {/* Run a real posture scan through the cloud_security agent. */}
      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Posture scan</h2>
            <p className="text-xs text-slate-500">
              Runs the DevSecOps cloud agent. Findings — including NOT_CONFIGURED — flow through the
              normal approval pipeline.
            </p>
          </div>
          {canScan ? (
            <button
              onClick={() => scan.mutate()}
              disabled={scan.isPending}
              className="inline-flex items-center gap-2 rounded bg-sky-600 px-3 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:bg-slate-700"
            >
              {scan.isPending ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" /> Scanning…
                </>
              ) : (
                <>
                  <Play className="h-4 w-4" /> Run scan
                </>
              )}
            </button>
          ) : (
            <span className="text-xs text-slate-500">Requires scan permission</span>
          )}
        </div>

        {scan.isError && (
          <p className="mt-3 flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
            <AlertTriangle className="h-4 w-4" /> {(scan.error as ApiError).message}
          </p>
        )}

        {scan.data && <ScanSummary result={scan.data} onOpenFindings={() => navigate("/findings")} />}
      </section>

      <p className="flex items-start gap-2 rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        {providers.data?.note ??
          "Readiness only. Cloud results are NOT VERIFIED without live credentials."}
      </p>
    </div>
  );
}

function ProviderCard({ status }: { status: CloudProviderStatus }) {
  return (
    <div
      className={`rounded-lg border p-4 ${
        status.ready ? "border-emerald-900 bg-emerald-950/30" : "border-amber-900 bg-amber-950/20"
      }`}
    >
      <div className="mb-2 flex items-center justify-between">
        <span className="text-sm font-semibold uppercase text-slate-100">{status.provider}</span>
        {status.ready ? (
          <span className="inline-flex items-center gap-1 text-xs text-emerald-400">
            <CheckCircle2 className="h-3.5 w-3.5" /> Ready
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-xs text-amber-400">
            <XCircle className="h-3.5 w-3.5" /> Not configured
          </span>
        )}
      </div>
      <div className="mb-2 flex gap-3 text-[11px]">
        <span className={status.sdk_installed ? "text-emerald-400" : "text-slate-500"}>
          {status.sdk_installed ? "SDK installed" : "SDK missing"}
        </span>
        <span className={status.credentials_present ? "text-emerald-400" : "text-slate-500"}>
          {status.credentials_present ? "credentials present" : "no credentials"}
        </span>
      </div>
      {!status.ready && <p className="text-xs text-slate-400">{status.reason}</p>}
    </div>
  );
}

function ScanSummary({ result, onOpenFindings }: { result: ScanResult; onOpenFindings: () => void }) {
  return (
    <div className="mt-4 space-y-3 rounded-lg border border-slate-800 bg-slate-950 p-4">
      <div className="flex items-center gap-2 text-sm text-emerald-300">
        <ShieldCheck className="h-4 w-4" /> Scan complete
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Tile label="Findings" value={result.findings_ingested} tone={result.findings_ingested > 0 ? "warn" : "good"} />
        <Tile label="Approvals" value={result.approvals_created} />
        <Tile label="Deduplicated" value={result.findings_deduplicated} />
        <Tile label="Below floor" value={result.findings_below_risk_floor} />
      </div>
      {result.findings_ingested > 0 && (
        <button
          onClick={onOpenFindings}
          className="inline-flex items-center gap-1.5 text-xs text-sky-400 hover:text-sky-300"
        >
          <Siren className="h-3.5 w-3.5" /> Open findings from this scan
        </button>
      )}
      {result.degraded_reasons.length > 0 && (
        <p className="rounded border border-amber-900 bg-amber-950/40 p-2 text-xs text-amber-300">
          Degraded: {result.degraded_reasons.join(", ")}
        </p>
      )}
    </div>
  );
}

function Tile({
  label,
  value,
  tone = "neutral",
}: {
  label: string;
  value: number | string;
  tone?: "neutral" | "good" | "warn";
}) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100",
    good: "text-emerald-400",
    warn: "text-amber-400",
  };
  return (
    <div className="rounded border border-slate-800 bg-slate-900 p-2.5">
      <p className="text-[11px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 text-lg font-semibold tabular-nums ${toneStyle[tone]}`}>{value}</p>
    </div>
  );
}
