import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Atom,
  ChevronRight,
  Info,
  Loader2,
  Play,
  Search,
  ShieldCheck,
} from "lucide-react";

import { RiskScore, SeverityBadge } from "../../components/Severity";
import { formatDateTime } from "../../components/ui";
import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";

// The quantum agent reports quantum-vulnerable cryptography (RSA/ECC on
// certificates, SSH keys, TLS) as `quantum_vulnerable_crypto` findings. Its
// readiness score, CBOM, and migration plan are produced by build_readiness()
// but are not exposed by any API, so they are not shown here — noted, not faked.
const QUANTUM_FINDING_TYPE = "quantum_vulnerable_crypto";

export default function QuantumSecurityPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { has } = useAuth();
  const canScan = has("scan:run");
  const [search, setSearch] = useState("");

  const findings = useQuery({
    queryKey: ["findings", "quantum"],
    queryFn: () => api.listFindings({ finding_type: QUANTUM_FINDING_TYPE, limit: 500 }),
    refetchInterval: 30_000,
  });

  const scan = useMutation({
    mutationFn: () => api.runScan("quantum", "full"),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["findings", "quantum"] }),
  });

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (findings.data?.findings ?? [])
      .filter(
        (f) =>
          q === "" ||
          [f.title, f.asset_path, f.remediation_status].some(
            (v) => v && v.toLowerCase().includes(q),
          ),
      )
      .sort((a, b) => b.risk_score - a.risk_score);
  }, [findings.data, search]);

  const all = findings.data?.findings ?? [];
  const criticalHigh = all.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const open = all.filter((f) => f.remediation_status === "open").length;

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
            <Atom className="h-5 w-5 text-sky-400" /> Quantum Security
          </h1>
          <p className="text-sm text-slate-400">
            Quantum-vulnerable cryptography on the host — certificates, SSH keys, and TLS using
            algorithms a quantum computer would break.
          </p>
        </div>
        {canScan && (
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
                <Play className="h-4 w-4" /> Run quantum scan
              </>
            )}
          </button>
        )}
      </header>

      {scan.isError && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(scan.error as ApiError).message}
        </p>
      )}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Tile label="Quantum-vulnerable" value={all.length} tone={all.length > 0 ? "warn" : "good"} />
        <Tile label="Critical / High" value={criticalHigh} tone={criticalHigh > 0 ? "danger" : "good"} />
        <Tile label="Open" value={open} tone={open > 0 ? "warn" : "good"} />
        <Tile label="Target" value="PQC (ML-KEM/DSA)" />
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
          <input
            type="text"
            placeholder="Search asset, algorithm, status…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
          />
        </div>
      </section>

      {findings.isError && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(findings.error as Error).message}
        </p>
      )}
      {findings.isLoading && (
        <p className="flex items-center gap-2 text-sm text-slate-500">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading cryptographic risks…
        </p>
      )}

      {findings.data && (
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Cryptographic asset</th>
                <th className="px-4 py-3">Location</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Detected</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => navigate(`/findings/${f.id}`)}
                  className="cursor-pointer border-b border-slate-900 last:border-0 hover:bg-slate-900/50"
                >
                  <td className="px-4 py-3"><SeverityBadge value={f.severity} /></td>
                  <td className="max-w-md px-4 py-3">
                    <span className="block truncate text-slate-200" title={f.title}>{f.title}</span>
                  </td>
                  <td className="max-w-[12rem] px-4 py-3">
                    {f.asset_path && (
                      <span className="block truncate font-mono text-xs text-slate-500" title={f.asset_path}>
                        {f.asset_path}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs capitalize text-slate-400">
                    {f.remediation_status.replace(/_/g, " ")}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <RiskScore score={f.risk_score} />
                      <span className="text-xs text-slate-500">{f.risk_score.toFixed(0)}</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500">{formatDateTime(f.created_at)}</td>
                  <td className="px-4 py-3"><ChevronRight className="h-4 w-4 text-slate-600" /></td>
                </tr>
              ))}
              {rows.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-slate-500">
                    <ShieldCheck className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                    No quantum-vulnerable cryptography recorded.
                    {canScan && " Run a quantum scan to inventory the host's cryptography."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      <p className="flex items-start gap-2 rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        Shows quantum-vulnerable cryptography (<span className="font-mono">quantum_vulnerable_crypto</span>{" "}
        findings). The agent also produces a post-quantum readiness score, a CBOM, and a migration
        plan, but those are not currently exposed by the backend API, so they are not shown here
        rather than reconstructed. Selecting a row opens the underlying finding.
      </p>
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
  tone?: "neutral" | "good" | "warn" | "danger";
}) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100",
    good: "text-emerald-400",
    warn: "text-amber-400",
    danger: "text-red-400",
  };
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
      <p className="text-[11px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 text-xl font-semibold tabular-nums ${toneStyle[tone]}`}>{value}</p>
    </div>
  );
}
