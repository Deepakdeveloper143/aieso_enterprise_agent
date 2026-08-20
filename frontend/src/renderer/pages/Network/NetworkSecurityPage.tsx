import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ChevronRight,
  Info,
  Loader2,
  Network,
  Play,
  Search,
  ShieldCheck,
} from "lucide-react";

import { RiskScore, SeverityBadge } from "../../components/Severity";
import { formatDateTime } from "../../components/ui";
import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { Finding } from "../../types";

// The network-specific finding types the network agent emits. Its generic
// `misconfiguration` / `policy_violation` findings are shared with other agents
// and so are deliberately excluded — this view claims only what is unambiguously
// network detection.
const CONNECTION_TYPES = ["malicious_connection", "reverse_shell", "suspicious_connection"];
const DNS_TYPES = ["suspicious_dns"];
const EXPOSURE_TYPES = ["exposed_service", "suspicious_listener"];
const NETWORK_TYPES = new Set([...CONNECTION_TYPES, ...DNS_TYPES, ...EXPOSURE_TYPES]);

type Lens = "all" | "connections" | "dns" | "exposure";

export default function NetworkSecurityPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { has } = useAuth();
  const canScan = has("scan:run");
  const [lens, setLens] = useState<Lens>("all");
  const [search, setSearch] = useState("");

  const findings = useQuery({
    queryKey: ["findings", "network"],
    queryFn: () => api.listFindings({ limit: 500 }),
    refetchInterval: 30_000,
  });

  const scan = useMutation({
    mutationFn: () => api.runScan("network", "full"),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["findings", "network"] }),
  });

  const network = useMemo(
    () => (findings.data?.findings ?? []).filter((f) => NETWORK_TYPES.has(f.finding_type)),
    [findings.data],
  );

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    const inLens = (f: Finding) => {
      if (lens === "connections") return CONNECTION_TYPES.includes(f.finding_type);
      if (lens === "dns") return DNS_TYPES.includes(f.finding_type);
      if (lens === "exposure") return EXPOSURE_TYPES.includes(f.finding_type);
      return true;
    };
    return network
      .filter(inLens)
      .filter(
        (f) =>
          q === "" ||
          [f.title, f.finding_type, f.asset_path].some((v) => v && v.toLowerCase().includes(q)),
      )
      .sort((a, b) => b.risk_score - a.risk_score);
  }, [network, lens, search]);

  const criticalHigh = network.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const malicious = network.filter((f) => CONNECTION_TYPES.includes(f.finding_type)).length;
  const exposed = network.filter((f) => EXPOSURE_TYPES.includes(f.finding_type)).length;

  const LENSES: { id: Lens; label: string }[] = [
    { id: "all", label: `All (${network.length})` },
    { id: "connections", label: "Connections" },
    { id: "dns", label: "DNS" },
    { id: "exposure", label: "Exposure" },
  ];

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
            <Network className="h-5 w-5 text-sky-400" /> Network Security
          </h1>
          <p className="text-sm text-slate-400">
            Host-based network detection — connections, DNS, listeners, and beaconing.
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
                <Play className="h-4 w-4" /> Run network scan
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
        <Tile label="Network findings" value={network.length} />
        <Tile label="Critical / High" value={criticalHigh} tone={criticalHigh > 0 ? "danger" : "good"} />
        <Tile label="Suspicious connections" value={malicious} tone={malicious > 0 ? "warn" : "good"} />
        <Tile label="Exposed services" value={exposed} tone={exposed > 0 ? "warn" : "good"} />
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 rounded border border-slate-800 bg-slate-950 p-1">
            {LENSES.map((l) => (
              <button
                key={l.id}
                onClick={() => setLens(l.id)}
                className={`rounded px-2.5 py-1 text-xs ${
                  lens === l.id ? "bg-slate-700 text-slate-100" : "text-slate-400 hover:text-slate-200"
                }`}
              >
                {l.label}
              </button>
            ))}
          </div>
          <div className="relative min-w-[200px] flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
            <input
              type="text"
              placeholder="Search title, type, asset…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>
      </section>

      {findings.isError && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(findings.error as Error).message}
        </p>
      )}
      {findings.isLoading && (
        <p className="flex items-center gap-2 text-sm text-slate-500">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading network findings…
        </p>
      )}

      {findings.data && (
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">Type</th>
                <th className="px-4 py-3">Asset</th>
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
                  <td className="max-w-xs px-4 py-3">
                    <span className="block truncate text-slate-200" title={f.title}>{f.title}</span>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{f.finding_type.replace(/_/g, " ")}</td>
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
                  <td colSpan={8} className="px-4 py-12 text-center text-slate-500">
                    <ShieldCheck className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                    No network findings
                    {network.length > 0 ? " match this view." : canScan ? ". Run a network scan to assess the host." : "."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      <p className="flex items-start gap-2 rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        Host-based network detection on the local host (connections, DNS, listeners). Standalone
        network-device or topology telemetry is not collected. Selecting a row opens the underlying
        finding.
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
