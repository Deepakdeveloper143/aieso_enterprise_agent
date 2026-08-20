import type { RiskLevel, Severity } from "../types";

const STYLES: Record<string, string> = {
  critical: "border-red-800 bg-red-950 text-red-300",
  high: "border-orange-800 bg-orange-950 text-orange-300",
  medium: "border-amber-800 bg-amber-950 text-amber-300",
  low: "border-sky-800 bg-sky-950 text-sky-300",
  minimal: "border-slate-700 bg-slate-800 text-slate-300",
  informational: "border-slate-700 bg-slate-800 text-slate-300",
};

/**
 * Severity is conveyed by the label text as well as colour — colour alone
 * fails for anyone who cannot distinguish red from orange, which is exactly
 * the distinction that matters most here.
 */
export function SeverityBadge({ value }: { value: Severity | RiskLevel | string }) {
  const style = STYLES[value] ?? STYLES.informational;
  return (
    <span
      className={`inline-flex shrink-0 items-center rounded border px-2 py-0.5 text-xs font-medium uppercase tracking-wide ${style}`}
    >
      {value}
    </span>
  );
}

export function RiskScore({ score }: { score: number }) {
  return (
    <span className="tabular-nums text-xs text-slate-400" title="Risk score out of 100">
      {score.toFixed(0)}
      <span className="text-slate-600">/100</span>
    </span>
  );
}
