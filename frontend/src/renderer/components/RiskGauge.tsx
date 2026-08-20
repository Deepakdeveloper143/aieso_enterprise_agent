// A semicircular risk gauge, ported from the ai-eso prototype and rewired to
// the console's palette so it sits alongside the existing panels rather than
// looking imported.
//
// The prototype hardcoded hex values; these come from the same slate/severity
// scale every other page uses, so a change to the theme reaches this too.

const SEVERITY_STROKE: Record<string, string> = {
  critical: "#ef4444", // red-500
  high: "#f97316", // orange-500
  medium: "#eab308", // yellow-500
  low: "#22c55e", // green-500
  informational: "#0ea5e9", // sky-500
};

const TRACK = "#1e293b"; // slate-800
const MUTED = "#64748b"; // slate-500

function arc(cx: number, cy: number, r: number, from: number, to: number): string {
  const rad = (deg: number) => (deg * Math.PI) / 180;
  const start = { x: cx + r * Math.cos(rad(from)), y: cy + r * Math.sin(rad(from)) };
  const end = { x: cx + r * Math.cos(rad(to)), y: cy + r * Math.sin(rad(to)) };
  const large = to - from > 180 ? 1 : 0;
  return `M ${start.x} ${start.y} A ${r} ${r} 0 ${large} 1 ${end.x} ${end.y}`;
}

export function RiskGauge({
  score,
  severity,
  label = "Risk",
}: {
  score: number;
  severity?: string | null;
  label?: string;
}) {
  // Clamped rather than trusted. The score is computed server-side and should
  // already be 0–100, but a needle that swings off the dial because of one bad
  // number is a bug someone reports as "the gauge is broken".
  const clamped = Math.max(0, Math.min(100, score));
  const colour = SEVERITY_STROKE[(severity ?? "").toLowerCase()] ?? SEVERITY_STROKE.informational;
  const angle = (clamped / 100) * 180 - 90;

  const cx = 90;
  const cy = 80;
  const r = 54;
  const needleLength = r - 16;

  return (
    <div className="flex flex-col items-center gap-1">
      <svg
        viewBox="0 0 180 104"
        width="180"
        height="104"
        role="img"
        // The number is in the SVG as text, but text inside a graphic is not
        // announced reliably — the label carries it for a screen reader.
        aria-label={`${label}: ${clamped.toFixed(0)} out of 100${
          severity ? `, ${severity} severity` : ""
        }`}
      >
        <path
          d={arc(cx, cy, r, -90, 90)}
          fill="none"
          stroke={TRACK}
          strokeWidth="12"
          strokeLinecap="round"
        />
        {clamped > 0 && (
          <path
            d={arc(cx, cy, r, -90, angle)}
            fill="none"
            stroke={colour}
            strokeWidth="12"
            strokeLinecap="round"
          />
        )}

        <line
          x1={cx}
          y1={cy}
          x2={cx + needleLength * Math.cos(((angle - 90) * Math.PI) / 180)}
          y2={cy + needleLength * Math.sin(((angle - 90) * Math.PI) / 180)}
          stroke={colour}
          strokeWidth="2.5"
          strokeLinecap="round"
        />
        <circle cx={cx} cy={cy} r="5" fill={colour} />

        <text
          x={cx}
          y={cy + 20}
          textAnchor="middle"
          fill={colour}
          fontSize="22"
          fontWeight="700"
          fontFamily="ui-monospace, monospace"
        >
          {clamped.toFixed(0)}
        </text>
        <text
          x={cx}
          y={cy + 32}
          textAnchor="middle"
          fill={MUTED}
          fontSize="9"
          letterSpacing="2"
          fontFamily="ui-monospace, monospace"
        >
          /100
        </text>

        <text x="34" y="98" textAnchor="middle" fill={MUTED} fontSize="8" fontFamily="ui-monospace, monospace">
          0
        </text>
        <text x="146" y="98" textAnchor="middle" fill={MUTED} fontSize="8" fontFamily="ui-monospace, monospace">
          100
        </text>
      </svg>

      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
    </div>
  );
}
