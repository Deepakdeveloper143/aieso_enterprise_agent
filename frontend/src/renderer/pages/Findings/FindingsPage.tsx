import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Loader2, Search, ArrowDown, ArrowUp, ChevronRight, Shield, X } from "lucide-react";
import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";

import { RiskScore, SeverityBadge } from "../../components/Severity";
import { RiskGauge } from "../../components/RiskGauge";
import { formatDateTime } from "../../components/ui";

import { api } from "../../services/api";
import type { Finding, FindingThreatContext } from "../../types";

const SEVERITIES = ["", "critical", "high", "medium", "low", "informational"];
const STATUSES = ["", "open", "remediating", "resolved", "suppressed", "false_positive"];

type SortField = "severity" | "risk_score" | "created_at" | "title";
type SortOrder = "asc" | "desc";

export default function FindingsPage() {
  const navigate = useNavigate();
  // The selected finding lives in the URL, so a finding is deep-linkable and
  // shareable: /findings/{id} opens straight to its detail, and the command
  // palette can jump to a specific one.
  const { id: selectedId } = useParams<{ id?: string }>();
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [sortField, setSortField] = useState<SortField>("created_at");
  const [sortOrder, setSortOrder] = useState<SortOrder>("desc");

  const findings = useQuery({
    queryKey: ["findings", severity, status],
    queryFn: () => api.listFindings({ 
      severity: severity || undefined, 
      remediation_status: status || undefined, 
      limit: 500 
    }),
    refetchInterval: 30_000,
  });

  const filteredAndSortedFindings = findings.data?.findings
    .filter(finding => {
      if (searchQuery) {
        const query = searchQuery.toLowerCase();
        return (
          finding.title.toLowerCase().includes(query) ||
          finding.finding_type.toLowerCase().includes(query) ||
          (finding.asset_path && finding.asset_path.toLowerCase().includes(query))
        );
      }
      return true;
    })
    .sort((a, b) => {
      let comparison = 0;
      
      switch (sortField) {
        case "severity":
          const severityOrder = ["critical", "high", "medium", "low", "informational"];
          comparison = severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity);
          break;
        case "risk_score":
          comparison = a.risk_score - b.risk_score;
          break;
        case "created_at":
          comparison = new Date(a.created_at).getTime() - new Date(b.created_at).getTime();
          break;
        case "title":
          comparison = a.title.localeCompare(b.title);
          break;
      }
      
      return sortOrder === "asc" ? comparison : -comparison;
    }) || [];

  const handleSort = (field: SortField) => {
    if (sortField === field) {
      setSortOrder(sortOrder === "asc" ? "desc" : "asc");
    } else {
      setSortField(field);
      setSortOrder("desc");
    }
  };

  const clearFilters = () => {
    setSeverity("");
    setStatus("");
    setSearchQuery("");
  };

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold text-slate-100">Security Findings</h1>
        <p className="text-sm text-slate-400">
          All detected security issues, including items below the approval threshold.
        </p>
      </header>

      {/* Filters and Search */}
      <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
        <div className="flex flex-wrap items-center gap-4">
          {/* Search */}
          <div className="flex-1 min-w-[200px]">
            <div className="relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
              <input
                type="text"
                placeholder="Search findings..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full rounded border border-slate-700 bg-slate-950 pl-9 pr-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:border-sky-500 focus:outline-none"
              />
            </div>
          </div>

          {/* Severity Filter */}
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

          {/* Status Filter */}
          <select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            {STATUSES.map((s) => (
              <option key={s || "all"} value={s}>
                {s ? `Status: ${s.replace(/_/g, ' ')}` : "All statuses"}
              </option>
            ))}
          </select>

          {/* Clear Filters */}
          {(severity || status || searchQuery) && (
            <button
              onClick={clearFilters}
              className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200"
            >
              <X className="h-3 w-3" />
              Clear filters
            </button>
          )}
        </div>

        {/* Results count */}
        <div className="mt-3 flex items-center justify-between text-xs text-slate-500">
          <span>
            {filteredAndSortedFindings.length} of {findings.data?.total || 0} findings
          </span>
          <div className="flex items-center gap-2">
            <span>Sort by:</span>
            <button
              onClick={() => handleSort("created_at")}
              className={`hover:text-slate-300 ${sortField === "created_at" ? "text-slate-200 font-medium" : ""}`}
            >
              Date {sortField === "created_at" && (sortOrder === "asc" ? <ArrowUp className="h-3 w-3 inline" /> : <ArrowDown className="h-3 w-3 inline" />)}
            </button>
            <button
              onClick={() => handleSort("severity")}
              className={`hover:text-slate-300 ${sortField === "severity" ? "text-slate-200 font-medium" : ""}`}
            >
              Severity {sortField === "severity" && (sortOrder === "asc" ? <ArrowUp className="h-3 w-3 inline" /> : <ArrowDown className="h-3 w-3 inline" />)}
            </button>
            <button
              onClick={() => handleSort("risk_score")}
              className={`hover:text-slate-300 ${sortField === "risk_score" ? "text-slate-200 font-medium" : ""}`}
            >
              Risk {sortField === "risk_score" && (sortOrder === "asc" ? <ArrowUp className="h-3 w-3 inline" /> : <ArrowDown className="h-3 w-3 inline" />)}
            </button>
          </div>
        </div>
      </section>

      {findings.isLoading && (
        <div className="flex items-center justify-center py-12 text-sm text-slate-500">
          <Loader2 className="h-5 w-5 animate-spin mr-2" /> Loading findings…
        </div>
      )}
      
      {findings.isError && (
        <div className="flex items-center justify-center gap-2 rounded border border-red-900 bg-red-950 p-4 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {(findings.error as Error).message}
        </div>
      )}

      {findings.data && (
        <>
          {/* Findings Table */}
          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th scope="col" className="px-4 py-3">Severity</th>
                  <th scope="col" className="px-4 py-3">Title</th>
                  <th scope="col" className="px-4 py-3">Type</th>
                  <th scope="col" className="px-4 py-3">Risk</th>
                  <th scope="col" className="px-4 py-3">Status</th>
                  <th scope="col" className="px-4 py-3">Asset</th>
                  <th scope="col" className="px-4 py-3">Last Seen</th>
                  <th scope="col" className="px-4 py-3">Occurrences</th>
                  <th scope="col" className="px-4 py-3"></th>
                </tr>
              </thead>
              <tbody>
                {filteredAndSortedFindings.map((f) => (
                  <tr
                    key={f.id}
                    className="border-b border-slate-900 last:border-0 hover:bg-slate-900/50 cursor-pointer"
                    onClick={() => navigate(`/findings/${f.id}`)}
                  >
                    <td className="px-4 py-3"><SeverityBadge value={f.severity} /></td>
                    <td className="max-w-md px-4 py-3">
                      <div className="flex items-start gap-2">
                        <span className="block truncate text-slate-200 font-medium" title={f.title}>{f.title}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-400">{f.finding_type}</td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <RiskScore score={f.risk_score} />
                        <span className="text-xs text-slate-500">{f.risk_score.toFixed(0)}</span>
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={f.remediation_status} />
                    </td>
                    <td className="px-4 py-3 max-w-xs">
                      {f.asset_path && (
                        <span className="block truncate text-xs text-slate-500" title={f.asset_path}>
                          {f.asset_path}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-500 text-xs">
                      {formatDateTime(f.created_at)}
                    </td>
                    <td className="px-4 py-3 tabular-nums text-slate-400">
                      {f.occurrence_count > 1 ? `${f.occurrence_count}×` : "1×"}
                    </td>
                    <td className="px-4 py-3">
                      <ChevronRight className="h-4 w-4 text-slate-600" />
                    </td>
                  </tr>
                ))}
                {filteredAndSortedFindings.length === 0 && (
                  <tr>
                    <td colSpan={9} className="px-4 py-12 text-center text-slate-500">
                      <Shield className="h-8 w-8 mx-auto mb-2 text-slate-600" />
                      No findings match your filters.
                      {findings.data.findings.length === 0 && " Run a scan to populate this view."}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* Finding Detail — driven by the URL param, so it is deep-linkable. */}
      {selectedId && (
        <FindingDetail
          id={selectedId}
          cached={findings.data?.findings.find((f) => f.id === selectedId) ?? null}
          onClose={() => navigate("/findings")}
        />
      )}
    </div>
  );
}

// Resolves the finding for a deep link. If the row is already in the loaded
// list it renders immediately; otherwise it fetches GET /findings/{id}, so a
// link opened cold (or to a finding outside the current page) still works.
function FindingDetail({
  id,
  cached,
  onClose,
}: {
  id: string;
  cached: Finding | null;
  onClose: () => void;
}) {
  const detail = useQuery({
    queryKey: ["finding", id],
    queryFn: () => api.getFinding(id),
    initialData: cached ?? undefined,
  });

  if (detail.data) {
    return <FindingDetailModal finding={detail.data} onClose={onClose} />;
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4" onClick={onClose}>
      <div
        className="w-full max-w-md rounded-lg border border-slate-700 bg-slate-900 p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Finding</h2>
          <button onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200">
            <X className="h-4 w-4" />
          </button>
        </div>
        {detail.isLoading && (
          <p className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading finding…
          </p>
        )}
        {detail.isError && (
          <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
            <AlertTriangle className="h-4 w-4" /> {(detail.error as Error).message}
          </p>
        )}
      </div>
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    open: "bg-red-950 text-red-300 border-red-800",
    remediating: "bg-sky-950 text-sky-300 border-sky-800",
    resolved: "bg-emerald-950 text-emerald-300 border-emerald-800",
    suppressed: "bg-slate-950 text-slate-300 border-slate-800",
    false_positive: "bg-amber-950 text-amber-300 border-amber-800",
  };
  
  const defaultStyle = "bg-slate-950 text-slate-300 border-slate-800";
  
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs capitalize ${styles[status] || defaultStyle}`}>
      {status.replace(/_/g, ' ')}
    </span>
  );
}

function FindingDetailModal({ finding, onClose }: { finding: Finding; onClose: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
      <div className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-lg border border-slate-700 bg-slate-900 p-6">
        <div className="flex items-start justify-between mb-4">
          <div className="flex items-start gap-3">
            <SeverityBadge value={finding.severity} />
            <div>
              <h2 className="text-lg font-semibold text-slate-100">{finding.title}</h2>
              <p className="text-sm text-slate-400">{finding.finding_type}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="space-y-4">
          {/* Risk Assessment */}
          <section className="grid grid-cols-2 gap-4 rounded-lg border border-slate-800 bg-slate-950 p-4">
            <div>
              <p className="text-xs text-slate-500 mb-1">Risk Score</p>
              <div className="flex items-center gap-3">
                <RiskGauge 
                  score={finding.risk_score} 
                  severity={finding.severity} 
                />
                <span className="text-2xl font-semibold text-slate-200">{finding.risk_score.toFixed(0)}</span>
              </div>
            </div>
            <div>
              <p className="text-xs text-slate-500 mb-1">Confidence</p>
              <p className="text-2xl font-semibold text-slate-200">{(finding.confidence_score * 100).toFixed(0)}%</p>
            </div>
          </section>

          {/* Description */}
          <section>
            <h3 className="text-sm font-semibold text-slate-200 mb-2">Description</h3>
            <p className="text-sm text-slate-300 whitespace-pre-wrap">{finding.description}</p>
          </section>

          {/* Asset Information */}
          {finding.asset_path && (
            <section className="rounded-lg border border-slate-800 bg-slate-950 p-4">
              <h3 className="text-sm font-semibold text-slate-200 mb-2">Affected Asset</h3>
              <p className="text-sm text-slate-300 font-mono">{finding.asset_path}</p>
            </section>
          )}

          {/* MITRE/CVE Information */}
          {(finding.mitre_technique || finding.cve_id) && (
            <section className="rounded-lg border border-slate-800 bg-slate-950 p-4">
              <h3 className="text-sm font-semibold text-slate-200 mb-2">Threat Intelligence</h3>
              <div className="grid grid-cols-2 gap-4 text-sm">
                {finding.mitre_technique && (
                  <div>
                    <p className="text-xs text-slate-500">MITRE Technique</p>
                    <p className="text-slate-300">{finding.mitre_technique}</p>
                  </div>
                )}
                {finding.cve_id && (
                  <div>
                    <p className="text-xs text-slate-500">CVE ID</p>
                    <p className="text-slate-300">{finding.cve_id}</p>
                  </div>
                )}
                {finding.mitre_tactic && (
                  <div>
                    <p className="text-xs text-slate-500">MITRE Tactic</p>
                    <p className="text-slate-300">{finding.mitre_tactic}</p>
                  </div>
                )}
                {finding.cvss_score && (
                  <div>
                    <p className="text-xs text-slate-500">CVSS Score</p>
                    <p className="text-slate-300">{finding.cvss_score}</p>
                  </div>
                )}
              </div>
            </section>
          )}

          {/* Threat Intelligence — real enrichment persisted on the finding.
              Values may be attacker-controlled strings, so they are rendered as
              plain text (React escapes them) and never as links. */}
          {finding.threat_intelligence && (
            <ThreatContextSection context={finding.threat_intelligence} />
          )}

          {/* Status and Timeline */}
          <section className="rounded-lg border border-slate-800 bg-slate-950 p-4">
            <h3 className="text-sm font-semibold text-slate-200 mb-2">Status & Timeline</h3>
            <div className="grid grid-cols-2 gap-4 text-sm">
              <div>
                <p className="text-xs text-slate-500">Current Status</p>
                <StatusBadge status={finding.remediation_status} />
              </div>
              <div>
                <p className="text-xs text-slate-500">First Detected</p>
                <p className="text-slate-300">{formatDateTime(finding.created_at)}</p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Last Updated</p>
                <p className="text-slate-300">{formatDateTime(finding.updated_at)}</p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Occurrences</p>
                <p className="text-slate-300">{finding.occurrence_count}×</p>
              </div>
            </div>
          </section>

          {/* Tags */}
          {finding.tags.length > 0 && (
            <section>
              <h3 className="text-sm font-semibold text-slate-200 mb-2">Tags</h3>
              <div className="flex flex-wrap gap-2">
                {finding.tags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded border border-slate-700 bg-slate-800 px-2 py-1 text-xs text-slate-300"
                  >
                    {tag}
                  </span>
                ))}
              </div>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}

function ThreatContextSection({ context }: { context: FindingThreatContext }) {
  const { indicator_matches, vulnerabilities, rationale, active_exploitation } = context;

  return (
    <section className="rounded-lg border border-slate-800 bg-slate-950 p-4">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-200">Threat Intelligence</h3>
        {active_exploitation && (
          <span className="inline-flex items-center gap-1 rounded border border-red-800 bg-red-950 px-2 py-0.5 text-xs text-red-300">
            Active exploitation
          </span>
        )}
      </div>

      {rationale.length > 0 && (
        <ul className="mb-3 space-y-1 text-xs text-slate-400">
          {rationale.map((line, i) => (
            <li key={i}>· {line}</li>
          ))}
        </ul>
      )}

      {indicator_matches.length > 0 && (
        <div className="mb-3">
          <p className="mb-1.5 text-xs font-semibold text-slate-400">Indicator matches</p>
          <div className="space-y-2">
            {indicator_matches.map((m, i) => (
              <div key={i} className="rounded border border-slate-800 bg-slate-900 p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-slate-500">
                    {m.indicator_type}
                  </span>
                  {/* Attacker-controlled: rendered as text, never a link. */}
                  <span className="break-all font-mono text-slate-200">{m.value}</span>
                  <span className="text-slate-500">· {m.confidence}</span>
                  <span className="ml-auto text-slate-600">{m.source}</span>
                </div>
                {m.description && <p className="mt-1 text-slate-500">{m.description}</p>}
                <div className="mt-1 flex flex-wrap gap-1">
                  {m.malware_family && (
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-amber-300">
                      malware: {m.malware_family}
                    </span>
                  )}
                  {m.techniques.map((t) => (
                    <span key={t} className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {vulnerabilities.length > 0 && (
        <div>
          <p className="mb-1.5 text-xs font-semibold text-slate-400">Vulnerability context</p>
          <div className="space-y-2">
            {vulnerabilities.map((v, i) => (
              <div key={i} className="rounded border border-slate-800 bg-slate-900 p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sky-300">{v.cve_id}</span>
                  {v.cvss_score != null && (
                    <span className="text-slate-400">CVSS {v.cvss_score.toFixed(1)}</span>
                  )}
                  {v.is_known_exploited && (
                    <span className="rounded border border-red-800 bg-red-950 px-1.5 py-0.5 text-[10px] text-red-300">
                      known exploited
                    </span>
                  )}
                  {v.has_public_exploit && (
                    <span className="rounded border border-amber-800 bg-amber-950 px-1.5 py-0.5 text-[10px] text-amber-300">
                      public exploit
                    </span>
                  )}
                  {v.patch_available && (
                    <span className="rounded border border-emerald-800 bg-emerald-950 px-1.5 py-0.5 text-[10px] text-emerald-300">
                      patch available
                    </span>
                  )}
                </div>
                {v.title && <p className="mt-1 text-slate-300">{v.title}</p>}
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
