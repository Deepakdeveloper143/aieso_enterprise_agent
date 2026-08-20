import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Bug, ChevronRight, Info, Loader2, Search } from "lucide-react";

import { RiskScore, SeverityBadge } from "../../components/Severity";
import { formatDateTime } from "../../components/ui";
import { api } from "../../services/api";
import type { Finding } from "../../types";

const SEVERITIES = ["", "critical", "high", "medium", "low", "informational"];
const SEVERITY_RANK: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

// A vulnerability is a finding that carries a CVE or a CVSS score. AI-ESO keeps
// no separate CVE catalogue — these are the vulnerability agent's findings seen
// through a CVE lens, so a vulnerability opens the same finding detail page.
function isVulnerability(f: Finding): boolean {
  return Boolean(f.cve_id) || f.cvss_score != null;
}

export default function VulnerabilitiesPage() {
  const navigate = useNavigate();
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");

  const findings = useQuery({
    queryKey: ["findings", severity, ""],
    queryFn: () => api.listFindings({ severity: severity || undefined, limit: 500 }),
    refetchInterval: 30_000,
  });

  const vulns = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (findings.data?.findings ?? [])
      .filter(isVulnerability)
      .filter((f) =>
        q === "" ||
        [f.cve_id, f.title, f.finding_type, f.asset_path, f.mitre_technique].some(
          (v) => v && v.toLowerCase().includes(q),
        ),
      )
      // Highest CVSS first, then severity, then risk — the order you triage in.
      .sort((a, b) => {
        const cvss = (b.cvss_score ?? 0) - (a.cvss_score ?? 0);
        if (cvss !== 0) return cvss;
        const sev = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
        if (sev !== 0) return sev;
        return b.risk_score - a.risk_score;
      });
  }, [findings.data, search]);

  const uniqueCves = useMemo(
    () => new Set(vulns.map((v) => v.cve_id).filter(Boolean)).size,
    [vulns],
  );
  const criticalHigh = vulns.filter((v) => v.severity === "critical" || v.severity === "high").length;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <Bug className="h-5 w-5 text-sky-400" /> Vulnerability Center
        </h1>
        <p className="text-sm text-slate-400">
          CVE- and CVSS-bearing findings, prioritized by exploitability signal and risk.
        </p>
      </header>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Tile label="Vulnerabilities" value={vulns.length} />
        <Tile label="Unique CVEs" value={uniqueCves} />
        <Tile label="Critical / High" value={criticalHigh} tone={criticalHigh > 0 ? "danger" : "good"} />
        <Tile
          label="Highest CVSS"
          value={vulns.length ? (vulns[0].cvss_score?.toFixed(1) ?? "—") : "—"}
        />
      </div>

      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="flex flex-wrap items-center gap-4">
          <div className="relative min-w-[200px] flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
            <input
              type="text"
              placeholder="Search CVE, title, asset, technique…"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            {SEVERITIES.map((s) => (
              <option key={s || "all"} value={s}>
                {s ? `Severity: ${s[0].toUpperCase() + s.slice(1)}` : "All severities"}
              </option>
            ))}
          </select>
        </div>
      </section>

      {findings.isError && (
        <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(findings.error as Error).message}
        </p>
      )}
      {findings.isLoading && (
        <p className="flex items-center gap-2 text-sm text-slate-500">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading vulnerabilities…
        </p>
      )}

      {findings.data && (
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-4 py-3">CVE</th>
                <th className="px-4 py-3">CVSS</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Title</th>
                <th className="px-4 py-3">Asset</th>
                <th className="px-4 py-3">MITRE</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Risk</th>
                <th className="px-4 py-3">Detected</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody>
              {vulns.map((v) => (
                <tr
                  key={v.id}
                  onClick={() => navigate(`/findings/${v.id}`)}
                  className="cursor-pointer border-b border-slate-900 last:border-0 hover:bg-slate-900/50"
                >
                  <td className="px-4 py-3 font-mono text-xs text-sky-300">{v.cve_id ?? "—"}</td>
                  <td className="px-4 py-3 tabular-nums text-slate-300">
                    {v.cvss_score != null ? v.cvss_score.toFixed(1) : "—"}
                  </td>
                  <td className="px-4 py-3"><SeverityBadge value={v.severity} /></td>
                  <td className="max-w-xs px-4 py-3">
                    <span className="block truncate text-slate-200" title={v.title}>{v.title}</span>
                  </td>
                  <td className="max-w-[12rem] px-4 py-3">
                    {v.asset_path && (
                      <span className="block truncate text-xs text-slate-500" title={v.asset_path}>
                        {v.asset_path}
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{v.mitre_technique ?? "—"}</td>
                  <td className="px-4 py-3 text-xs capitalize text-slate-400">
                    {v.remediation_status.replace(/_/g, " ")}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <RiskScore score={v.risk_score} />
                      <span className="text-xs text-slate-500">{v.risk_score.toFixed(0)}</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500">{formatDateTime(v.created_at)}</td>
                  <td className="px-4 py-3">
                    <ChevronRight className="h-4 w-4 text-slate-600" />
                  </td>
                </tr>
              ))}
              {vulns.length === 0 && (
                <tr>
                  <td colSpan={10} className="px-4 py-12 text-center text-slate-500">
                    <Bug className="mx-auto mb-2 h-8 w-8 text-slate-600" />
                    No CVE- or CVSS-bearing findings.
                    {findings.data.findings.length > 0
                      ? " None of the current findings carry a CVE."
                      : " Run a vulnerability scan to populate this view."}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      <p className="flex items-start gap-2 rounded border border-slate-800 bg-slate-950 p-3 text-xs text-slate-500">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        Derived from findings that carry a CVE or CVSS score — AI-ESO maintains no separate CVE
        catalogue. Selecting a row opens the underlying finding.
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
