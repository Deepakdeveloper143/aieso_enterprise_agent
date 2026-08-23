import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, ChevronRight, Crosshair, Database, Info, Loader2, Radar, RefreshCw, Search, Wifi } from "lucide-react";

import { RiskScore, SeverityBadge } from "../../components/Severity";
import { formatDateTime } from "../../components/ui";
import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { Finding, ThreatFeedStatus } from "../../types";

// The threat-intelligence signals the backend persists onto a finding's tags
// during enrichment. There is no threat-actor / campaign / feed API — those
// live inside the enrichment service and never reach the wire — so this view is
// built strictly from what a finding actually carries. Nothing here is invented.
const EXPLOITATION_TAGS = ["known_exploited", "public_exploit", "active_incident"];
const IOC_TAGS = ["ioc_match"];
const BEHAVIOR_TAGS = ["destructive", "persistence_capable", "defense_evasion"];
const KNOWN_TAGS = new Set([...EXPLOITATION_TAGS, ...IOC_TAGS, ...BEHAVIOR_TAGS, "low_confidence"]);

const TAG_STYLE: Record<string, string> = {
  known_exploited: "border-red-800 bg-red-950 text-red-300",
  public_exploit: "border-red-800 bg-red-950 text-red-300",
  active_incident: "border-red-800 bg-red-950 text-red-300",
  ioc_match: "border-amber-800 bg-amber-950 text-amber-300",
  destructive: "border-orange-800 bg-orange-950 text-orange-300",
  persistence_capable: "border-sky-800 bg-sky-950 text-sky-300",
  defense_evasion: "border-sky-800 bg-sky-950 text-sky-300",
  low_confidence: "border-slate-700 bg-slate-800 text-slate-400",
};

function threatTags(f: Finding): string[] {
  return (f.tags ?? []).filter((t) => KNOWN_TAGS.has(t) || t.startsWith("malware:"));
}

function isThreatRelevant(f: Finding): boolean {
  return threatTags(f).length > 0 || Boolean(f.mitre_technique);
}

type Lens = "all" | "exploitation" | "ioc" | "behavior";

export default function ThreatIntelPage() {
  const navigate = useNavigate();
  const [lens, setLens] = useState<Lens>("all");
  const [search, setSearch] = useState("");

  const findings = useQuery({
    queryKey: ["findings", "", ""],
    queryFn: () => api.listFindings({ limit: 500 }),
    refetchInterval: 30_000,
  });

  const threats = useMemo(() => {
    const all = (findings.data?.findings ?? []).filter(isThreatRelevant);
    const q = search.trim().toLowerCase();
    return all
      .filter((f) => {
        const tags = threatTags(f);
        if (lens === "exploitation") return tags.some((t) => EXPLOITATION_TAGS.includes(t));
        if (lens === "ioc") return tags.some((t) => IOC_TAGS.includes(t) || t.startsWith("malware:"));
        if (lens === "behavior") return tags.some((t) => BEHAVIOR_TAGS.includes(t));
        return true;
      })
      .filter(
        (f) =>
          q === "" ||
          [f.title, f.finding_type, f.asset_path, f.mitre_technique, ...(f.tags ?? [])].some(
            (v) => v && v.toLowerCase().includes(q),
          ),
      )
      .sort((a, b) => b.risk_score - a.risk_score);
  }, [findings.data, lens, search]);

  const all = useMemo(() => (findings.data?.findings ?? []).filter(isThreatRelevant), [findings.data]);
  const exploitation = all.filter((f) => threatTags(f).some((t) => EXPLOITATION_TAGS.includes(t))).length;
  const iocs = all.filter((f) => threatTags(f).some((t) => IOC_TAGS.includes(t))).length;
  const techniques = new Set(all.map((f) => f.mitre_technique).filter(Boolean)).size;

  const LENSES: { id: Lens; label: string }[] = [
    { id: "all", label: `All (${all.length})` },
    { id: "exploitation", label: "Active exploitation" },
    { id: "ioc", label: "IOC matches" },
    { id: "behavior", label: "ATT&CK behavior" },
  ];

  return (
    <div className="space-y-6">
      <header>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <Crosshair className="h-5 w-5 text-sky-400" /> Threat Intelligence
        </h1>
        <p className="text-sm text-slate-400">
          Findings carrying threat-intel enrichment — IOC matches, known-exploited and
          public-exploit flags, and ATT&amp;CK behavior.
        </p>
      </header>

      <ThreatFeedsPanel />

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Tile label="Threat-relevant" value={all.length} />
        <Tile label="Active exploitation" value={exploitation} tone={exploitation > 0 ? "danger" : "good"} />
        <Tile label="IOC matches" value={iocs} tone={iocs > 0 ? "warn" : "neutral"} />
        <Tile label="ATT&CK techniques" value={techniques} />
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
              placeholder="Search title, asset, technique, tag…"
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
          <Loader2 className="h-4 w-4 animate-spin" /> Loading threat intelligence…
        </p>
      )}

      {findings.data && (
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">Threat signals</th>
                <th className="px-4 py-3">MITRE</th>
                <th className="px-4 py-3">Asset</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Detected</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody>
              {threats.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => navigate(`/findings/${f.id}`)}
                  className="cursor-pointer border-b border-slate-900 last:border-0 hover:bg-slate-900/50"
                >
                  <td className="px-4 py-3"><SeverityBadge value={f.severity} /></td>
                  <td className="max-w-xs px-4 py-3">
                    <span className="block truncate text-slate-200" title={f.title}>{f.title}</span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {threatTags(f).map((t) => (
                        <span
                          key={t}
                          className={`rounded border px-1.5 py-0.5 text-[11px] ${
                            TAG_STYLE[t] ?? "border-slate-700 bg-slate-800 text-slate-300"
                          }`}
                        >
                          {t.replace(/_/g, " ")}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{f.mitre_technique ?? "—"}</td>
                  <td className="max-w-[12rem] px-4 py-3">
                    {f.asset_path && (
                      <span className="block truncate text-xs text-slate-500" title={f.asset_path}>
                        {f.asset_path}
                      </span>
                    )}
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
              {threats.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-12 text-center text-slate-500">
                    <Radar className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                    No threat-enriched findings
                    {findings.data.findings.length > 0
                      ? " match this view."
                      : ". Run a scan to populate threat intelligence."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      <p className="flex items-start gap-2 rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        Derived from threat-intelligence enrichment persisted on findings. Threat actors, campaigns,
        and raw indicator feeds are not exposed by the backend API, so they are not shown here rather
        than reconstructed. Selecting a row opens the underlying finding.
      </p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Threat Feeds — the real feed state (baseline vs external), never a silent
// "running on the built-in baseline". Explains WHY, WHAT is missing, HOW to fix.
// ---------------------------------------------------------------------------

const MODE_STYLE: Record<string, string> = {
  external: "border-emerald-700 bg-emerald-950/50 text-emerald-300",
  baseline: "border-amber-700 bg-amber-950/50 text-amber-300",
};
const STATUS_STYLE: Record<string, string> = {
  healthy: "text-emerald-400",
  degraded: "text-amber-400",
  error: "text-red-400",
  not_configured: "text-slate-400",
};

function ThreatFeedsPanel() {
  const qc = useQueryClient();
  const isAdmin = useAuth((s) => s.has("org:manage"));
  const [msg, setMsg] = useState<string | null>(null);

  const status = useQuery({
    queryKey: ["threat-feeds", "status"],
    queryFn: api.threatFeedStatus,
    refetchInterval: 60_000,
  });

  const sync = useMutation({
    mutationFn: () => api.threatFeedSync(),
    onSuccess: (r) => {
      setMsg(`Sync complete — ${r.indicators_loaded} indicators, ${r.vulnerabilities_loaded} vulnerabilities loaded.`);
      void qc.invalidateQueries({ queryKey: ["threat-feeds", "status"] });
    },
    onError: (e) =>
      setMsg(e instanceof ApiError ? e.message : e instanceof Error ? e.message : "Sync failed."),
  });

  const test = useMutation({
    mutationFn: () => api.threatFeedTestConnection(),
    onSuccess: (r) =>
      setMsg(
        r.success
          ? `Connection OK (${r.provider}${r.latency_ms != null ? `, ${r.latency_ms}ms` : ""}).`
          : `Connection ${r.status}${r.error ? ` — ${r.error}` : ""}.`,
      ),
    onError: (e) => setMsg(e instanceof Error ? e.message : "Test failed."),
  });

  if (status.isLoading) {
    return (
      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4 text-sm text-slate-400">
        <Loader2 className="mr-2 inline h-4 w-4 animate-spin" /> Loading threat-feed status…
      </section>
    );
  }
  if (status.isError || !status.data) {
    return (
      <section className="rounded-lg border border-red-900 bg-red-950/40 p-4 text-sm text-red-300">
        <AlertTriangle className="mr-2 inline h-4 w-4" /> Could not load threat-feed status.
      </section>
    );
  }

  const d: ThreatFeedStatus = status.data;
  const modeLabel = d.mode === "external" ? "EXTERNAL" : "BASELINE";
  const statusLabel = d.status.replace("_", " ").toUpperCase();

  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
          <Radar className="h-4 w-4 text-sky-400" /> Threat Feeds
        </h2>
        <div className="flex items-center gap-2">
          <span className={`rounded border px-2 py-0.5 text-[11px] font-medium ${MODE_STYLE[d.mode] ?? MODE_STYLE.baseline}`}>
            MODE: {modeLabel}
          </span>
          <span className={`text-xs font-medium ${STATUS_STYLE[d.status] ?? "text-slate-400"}`}>{statusLabel}</span>
        </div>
      </div>

      {/* Baseline mode — explain why, plainly */}
      {d.mode === "baseline" && (
        <div className="rounded border border-amber-900/60 bg-amber-950/30 p-3 text-xs text-amber-200">
          <p className="flex items-start gap-1.5">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>
              <strong>External threat intelligence: NOT CONFIGURED.</strong> {d.reason}
            </span>
          </p>
          <p className="mt-2 text-slate-400">
            The built-in baseline is active ({d.baseline.indicators} indicators, {d.baseline.vulnerabilities} vulnerabilities,
            {" "}{d.baseline.mitre_techniques} ATT&amp;CK techniques). To use an external feed, set
            {" "}<span className="font-mono text-slate-300">THREAT_FEED_DIRECTORY</span> to a folder of feed files and sync.
          </p>
        </div>
      )}

      {/* External feeds — real per-feed cards */}
      {d.feeds.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2">
          {d.feeds.map((f) => (
            <div key={f.id} className="rounded border border-slate-800 bg-slate-950 p-3">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 text-sm text-slate-200">
                  <Database className="h-3.5 w-3.5 text-slate-500" /> {f.name}
                </span>
                <span className={`text-xs font-medium ${STATUS_STYLE[f.status] ?? "text-slate-400"}`}>
                  {f.status.toUpperCase()}
                </span>
              </div>
              <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-[11px]">
                <Row2 label="Provider" value={f.provider} />
                <Row2 label="Indicators" value={f.indicators != null ? String(f.indicators) : "—"} />
                <Row2 label="Last sync" value={f.last_sync ? formatDateTime(f.last_sync) : "never"} />
                <Row2 label="Source" value={f.source ?? "—"} />
              </dl>
              {f.error && <p className="mt-1 text-[11px] text-red-400">Error: {f.error}</p>}
            </div>
          ))}
        </div>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <button
          onClick={() => { setMsg(null); test.mutate(); }}
          disabled={!isAdmin || test.isPending}
          title={isAdmin ? undefined : "Only administrators can manage feeds"}
          className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40"
        >
          {test.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Wifi className="h-3.5 w-3.5" />} Test Connection
        </button>
        <button
          onClick={() => { setMsg(null); sync.mutate(); }}
          disabled={!isAdmin || d.mode !== "external" || sync.isPending}
          title={d.mode !== "external" ? "Configure an external feed first" : isAdmin ? undefined : "Only administrators can manage feeds"}
          className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40"
        >
          {sync.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />} Sync Now
        </button>
        {msg && (
          <span className="inline-flex items-center gap-1 text-xs text-slate-300">
            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" /> {msg}
          </span>
        )}
      </div>
    </section>
  );
}

function Row2({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt className="text-slate-500">{label}</dt>
      <dd className="truncate text-right text-slate-300" title={value}>{value}</dd>
    </>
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
