import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, GitBranch, Loader2, ShieldAlert, X } from "lucide-react";
import { useMemo, useState } from "react";

import { api } from "../../services/api";
import type { GraphNode, NodeRisk, SecurityGraph } from "../../types";

// Column order for the layered layout — a deterministic, dependency-free graph.
const TYPE_ORDER = ["user", "device", "scan", "investigation", "finding", "ioc", "approval", "secure_share"];
const TYPE_LABEL: Record<string, string> = {
  user: "Users", device: "Devices", scan: "Scans", investigation: "Incidents",
  finding: "Findings", ioc: "Threat IOCs", approval: "Approvals", secure_share: "Secure Shares",
};
const TYPE_COLOR: Record<string, string> = {
  user: "#38bdf8", device: "#a78bfa", scan: "#64748b", investigation: "#fb923c",
  finding: "#f59e0b", ioc: "#ef4444", approval: "#c084fc", secure_share: "#34d399",
};
const SEV_COLOR: Record<string, string> = {
  critical: "#ef4444", high: "#fb923c", medium: "#f59e0b", low: "#38bdf8", informational: "#64748b",
};

const COL_W = 210;
const ROW_H = 34;
const R = 7;

export default function SecurityGraphPage() {
  const [selected, setSelected] = useState<GraphNode | null>(null);

  const graph = useQuery({ queryKey: ["security-graph"], queryFn: api.securityGraph, refetchInterval: 30_000 });
  const paths = useQuery({ queryKey: ["security-graph", "paths"], queryFn: api.securityGraphAttackPaths });
  const risk = useQuery<NodeRisk>({
    queryKey: ["security-graph", "risk", selected?.id],
    queryFn: () => api.securityGraphNodeRisk(selected!.type, selected!.id.split(":").slice(1).join(":")),
    enabled: !!selected && selected.type === "device",
  });

  // Layered layout: x by type column, y stacked within the column.
  const layout = useMemo(() => {
    const g: SecurityGraph | undefined = graph.data;
    if (!g) return { pos: new Map<string, { x: number; y: number }>(), width: 0, height: 0 };
    const cols = TYPE_ORDER.filter((t) => g.nodes.some((n) => n.type === t));
    const pos = new Map<string, { x: number; y: number }>();
    let maxRows = 0;
    cols.forEach((type, ci) => {
      const inCol = g.nodes.filter((n) => n.type === type);
      maxRows = Math.max(maxRows, inCol.length);
      inCol.forEach((n, ri) => pos.set(n.id, { x: 90 + ci * COL_W, y: 60 + ri * ROW_H }));
    });
    return { pos, cols, width: 90 + cols.length * COL_W, height: 60 + maxRows * ROW_H + 20 };
  }, [graph.data]);

  if (graph.isLoading) {
    return <div className="flex items-center justify-center py-20 text-sm text-slate-400"><Loader2 className="mr-2 h-4 w-4 animate-spin" /> Building security graph…</div>;
  }
  if (graph.isError || !graph.data) {
    return <div className="rounded border border-red-900 bg-red-950 p-4 text-sm text-red-300"><AlertTriangle className="mr-2 inline h-4 w-4" /> Could not load the security graph.</div>;
  }

  const g = graph.data;

  return (
    <div className="space-y-6">
      <header>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <GitBranch className="h-5 w-5 text-sky-400" /> Security Graph
        </h1>
        <p className="text-sm text-slate-400">
          Relationships built strictly from real data — {g.counts.nodes} nodes, {g.counts.edges} edges.
          {g.counts.findings_capped && " (findings capped at 200)"} Click a device to see why it's risky.
        </p>
      </header>

      {g.nodes.length === 0 ? (
        <p className="rounded-lg border border-slate-800 bg-slate-900 p-6 text-sm text-slate-500">
          No security relationships yet. Run a scan or investigation to populate the graph.
        </p>
      ) : (
        <section className="overflow-auto rounded-lg border border-slate-800 bg-slate-900">
          <svg width={Math.max(layout.width, 320)} height={Math.max(layout.height, 200)} className="min-w-full">
            {/* column headers */}
            {(layout.cols ?? []).map((type, ci) => (
              <text key={type} x={90 + ci * COL_W} y={30} className="fill-slate-500" fontSize={11} textAnchor="middle">
                {TYPE_LABEL[type] ?? type}
              </text>
            ))}
            {/* edges */}
            {g.edges.map((e, i) => {
              const s = layout.pos.get(e.source); const t = layout.pos.get(e.target);
              if (!s || !t) return null;
              return <line key={i} x1={s.x} y1={s.y} x2={t.x} y2={t.y} stroke="#334155" strokeWidth={1} />;
            })}
            {/* nodes */}
            {g.nodes.map((n) => {
              const p = layout.pos.get(n.id); if (!p) return null;
              const color = n.type === "finding" && n.severity ? (SEV_COLOR[n.severity] ?? TYPE_COLOR.finding) : TYPE_COLOR[n.type] ?? "#94a3b8";
              const isSel = selected?.id === n.id;
              return (
                <g key={n.id} onClick={() => setSelected(n)} style={{ cursor: "pointer" }}>
                  <circle cx={p.x} cy={p.y} r={isSel ? R + 2 : R} fill={color} stroke={isSel ? "#e2e8f0" : "transparent"} strokeWidth={2} />
                  <text x={p.x + 12} y={p.y + 4} fontSize={11} className="fill-slate-300">{String(n.label).slice(0, 22)}</text>
                </g>
              );
            })}
          </svg>
        </section>
      )}

      {/* selected node detail */}
      {selected && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">
              <span className="capitalize">{selected.type}</span>: {selected.label}
            </h2>
            <button onClick={() => setSelected(null)} className="text-slate-500 hover:text-slate-300"><X className="h-4 w-4" /></button>
          </div>
          {selected.type !== "device" ? (
            <p className="text-xs text-slate-500">Why-risky detail is available for device nodes in this phase.</p>
          ) : risk.isLoading ? (
            <p className="text-xs text-slate-400"><Loader2 className="mr-1 inline h-3 w-3 animate-spin" /> Aggregating findings…</p>
          ) : risk.data ? (
            <div className="text-xs text-slate-300">
              <p><span className="text-slate-500">Findings:</span> {risk.data.finding_count} · <span className="text-slate-500">Worst:</span> <span className="capitalize">{risk.data.worst_severity ?? "—"}</span> · <span className="text-slate-500">Max risk:</span> {risk.data.max_risk_score}</p>
              <ul className="mt-2 space-y-1">
                {(risk.data.top_findings ?? []).map((f) => (
                  <li key={f.id} className="flex items-center gap-2">
                    <span className="rounded px-1.5 py-0.5 text-[10px] capitalize" style={{ background: (SEV_COLOR[f.severity] ?? "#334155") + "33", color: SEV_COLOR[f.severity] ?? "#cbd5e1" }}>{f.severity}</span>
                    <span className="text-slate-300">{f.title}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </section>
      )}

      {/* attack paths */}
      <section>
        <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-200">
          <ShieldAlert className="h-4 w-4 text-red-400" /> Attack Paths
          <span className="text-xs font-normal text-slate-500">{paths.data ? `${paths.data.count} observed exposure path(s)` : ""}</span>
        </h2>
        {paths.isLoading ? (
          <p className="text-xs text-slate-400"><Loader2 className="mr-1 inline h-3 w-3 animate-spin" /> Analyzing…</p>
        ) : (paths.data?.count ?? 0) === 0 ? (
          <p className="rounded border border-slate-800 bg-slate-900 p-3 text-xs text-slate-500">
            No exposure paths — no high/critical finding currently sits on a device assigned to a privileged user.
          </p>
        ) : (
          <div className="space-y-2">
            {paths.data!.paths.map((pth, i) => (
              <div key={i} className="rounded border border-orange-900/50 bg-orange-950/20 p-3 text-xs">
                <div className="flex flex-wrap items-center gap-1 text-slate-200">
                  {pth.path.map((hop, j) => (
                    <span key={j} className="flex items-center gap-1">
                      <span className="rounded bg-slate-800 px-1.5 py-0.5">{hop.label}{hop.role ? ` (${hop.role})` : ""}</span>
                      {j < pth.path.length - 1 && <span className="text-slate-600">→</span>}
                    </span>
                  ))}
                </div>
                <p className="mt-1 text-slate-400"><span className="text-orange-300">Recommended:</span> {pth.recommended_control}</p>
              </div>
            ))}
            <p className="text-[11px] text-slate-600">{paths.data!.note}</p>
          </div>
        )}
      </section>
    </div>
  );
}
