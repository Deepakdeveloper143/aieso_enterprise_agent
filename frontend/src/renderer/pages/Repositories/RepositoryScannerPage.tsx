import { useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardCheck,
  FileArchive,
  GitBranch,
  Loader2,
  ShieldCheck,
  Siren,
} from "lucide-react";

import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { RepositoryScanResult } from "../../types";

// Mirrors the backend's ZIP cap (25 MB) for the legacy upload path.
const MAX_BYTES = 25 * 1024 * 1024;

function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

const PIPELINE = ["Repository", "Supervisor", "DevSecOps agent", "Findings", "Approval", "Verification"];

// The providers the backend allows. Client-side detection is a courtesy — the
// server enforces the same allowlist (the SSRF control) and 422s anything else.
const PROVIDERS: Record<string, string> = {
  "github.com": "GitHub",
  "gitlab.com": "GitLab",
  "bitbucket.org": "Bitbucket",
};

interface ParsedRepo {
  valid: boolean;
  provider?: string;
  owner?: string;
  name?: string;
  reason?: string;
}

function parseRepoUrl(raw: string): ParsedRepo {
  const value = raw.trim();
  if (!value) return { valid: false };
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return { valid: false, reason: "Enter a full https:// repository URL." };
  }
  if (url.protocol !== "https:") return { valid: false, reason: "Only https:// URLs are supported." };
  if (url.username || url.password) return { valid: false, reason: "Do not put credentials in the URL." };
  const host = url.hostname.toLowerCase();
  const provider = PROVIDERS[host];
  if (!provider) {
    return { valid: false, reason: `Unsupported provider. Allowed: ${Object.values(PROVIDERS).join(", ")}.` };
  }
  const parts = url.pathname.split("/").filter(Boolean);
  if (parts.length < 2) return { valid: false, reason: "URL must be https://<provider>/<owner>/<repository>." };
  const name = parts[1].replace(/\.git$/, "");
  return { valid: true, provider, owner: parts[0], name };
}

export default function RepositoryScannerPage() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canScan = has("scan:run");

  const [repoUrl, setRepoUrl] = useState("");
  const [ref, setRef] = useState("");
  const [profile, setProfile] = useState<"quick" | "full">("full");
  // Shared by the URL scan and the legacy ZIP upload, so both render through the
  // same result view.
  const [result, setResult] = useState<RepositoryScanResult | null>(null);

  const parsed = useMemo(() => parseRepoUrl(repoUrl), [repoUrl]);

  const scan = useMutation({
    mutationFn: () => api.scanRepositoryUrl(repoUrl.trim(), profile, ref),
    onSuccess: setResult,
  });

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <header>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <FileArchive className="h-5 w-5 text-sky-400" /> Repository Security Scanner
        </h1>
        <p className="text-sm text-slate-400">
          Paste a public repository URL. It is cloned into an isolated sandbox, scanned by the
          DevSecOps agent, and deleted — nothing is stored or executed.
        </p>
      </header>

      <div className="flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 p-3 text-xs text-slate-500">
        {PIPELINE.map((stage, i) => (
          <span key={stage} className="flex items-center gap-1">
            <span className="text-slate-400">{stage}</span>
            {i < PIPELINE.length - 1 && <ArrowRight className="h-3 w-3 text-slate-700" />}
          </span>
        ))}
      </div>

      {!canScan && (
        <p className="flex items-center gap-2 rounded border border-amber-900 bg-amber-950 p-3 text-sm text-amber-200">
          <AlertTriangle className="h-4 w-4" /> Your role cannot run scans.
        </p>
      )}

      {!result && (
        <section className="space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-400">Repository URL</label>
            <input
              type="url"
              value={repoUrl}
              onChange={(e) => {
                setRepoUrl(e.target.value);
                scan.reset();
              }}
              placeholder="https://github.com/owner/repository"
              disabled={!canScan || scan.isPending}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-600 focus:outline-none"
            />
            {repoUrl.trim() && !parsed.valid && parsed.reason && (
              <p className="mt-1.5 flex items-center gap-1.5 text-xs text-amber-400">
                <AlertTriangle className="h-3.5 w-3.5" /> {parsed.reason}
              </p>
            )}
            {parsed.valid && (
              <p className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">{parsed.provider}</span>
                <span className="font-mono">{parsed.owner}/{parsed.name}</span>
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-end gap-4">
            <div>
              <label className="mb-1 flex items-center gap-1 text-xs font-medium text-slate-400">
                <GitBranch className="h-3 w-3" /> Branch / ref (optional)
              </label>
              <input
                type="text"
                value={ref}
                onChange={(e) => setRef(e.target.value)}
                placeholder="main"
                disabled={!canScan || scan.isPending}
                className="w-40 rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-600 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400">Scan profile</label>
              <select
                value={profile}
                onChange={(e) => setProfile(e.target.value as "quick" | "full")}
                disabled={!canScan || scan.isPending}
                className="rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 focus:border-sky-600 focus:outline-none"
              >
                <option value="full">Full security scan</option>
                <option value="quick">Quick scan</option>
              </select>
            </div>
          </div>

          <button
            onClick={() => scan.mutate()}
            disabled={!canScan || scan.isPending || !parsed.valid}
            className="inline-flex items-center gap-2 rounded bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:bg-slate-700"
          >
            {scan.isPending ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" /> Acquiring &amp; scanning…
              </>
            ) : (
              <>
                <ShieldCheck className="h-4 w-4" /> Start repository scan
              </>
            )}
          </button>

          {scan.isPending && (
            <p className="text-xs text-slate-500">
              Validating → acquiring → isolated workspace → scanning → processing. The scan runs
              synchronously; findings appear here when the agent finishes.
            </p>
          )}

          {scan.isError && (
            <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
              <AlertTriangle className="h-4 w-4" /> {(scan.error as ApiError).message}
            </p>
          )}

          <p className="border-t border-slate-800 pt-3 text-xs text-slate-600">
            Private repositories require repository integration credentials, which are not currently
            configured — only public repositories can be scanned.
          </p>

          <LegacyZipUpload disabled={!canScan} onScanned={setResult} />
        </section>
      )}

      {result && (
        <ScanResultView
          result={result}
          onReset={() => {
            scan.reset();
            setResult(null);
            setRepoUrl("");
            setRef("");
          }}
          onOpenFinding={(id) => navigate(`/findings/${id}`)}
          onOpenFindings={() => navigate("/findings")}
          onOpenApprovals={() => navigate("/approvals")}
          canApprove={has("approval:read")}
        />
      )}
    </div>
  );
}

// The legacy ZIP path, kept behind a disclosure so the primary flow stays URL.
// Reuses the existing multipart endpoint unchanged.
function LegacyZipUpload({ disabled, onScanned }: { disabled: boolean; onScanned: (r: RepositoryScanResult) => void }) {
  const [open, setOpen] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const upload = useMutation({
    mutationFn: (file: File) => api.scanRepository(file, "full"),
    onSuccess: onScanned,
  });

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="text-xs text-slate-500 underline-offset-2 hover:text-slate-300 hover:underline"
      >
        Advanced: scan an uploaded .zip instead
      </button>
    );
  }

  return (
    <div className="rounded border border-slate-800 bg-slate-950 p-3">
      <p className="mb-2 text-xs text-slate-400">Upload a .zip archive (≤ 25 MB). Never executed.</p>
      <input
        ref={inputRef}
        type="file"
        accept=".zip,application/zip"
        disabled={disabled || upload.isPending}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f && f.name.toLowerCase().endsWith(".zip") && f.size > 0 && f.size <= MAX_BYTES) {
            upload.mutate(f);
          }
        }}
        className="text-xs text-slate-400"
      />
      {upload.isPending && (
        <p className="mt-2 flex items-center gap-1.5 text-xs text-slate-500">
          <Loader2 className="h-3.5 w-3.5 animate-spin" /> Scanning…
        </p>
      )}
      {upload.isError && (
        <p className="mt-2 text-xs text-red-400">{(upload.error as ApiError).message}</p>
      )}
    </div>
  );
}

function ScanResultView({
  result,
  onReset,
  onOpenFinding,
  onOpenFindings,
  onOpenApprovals,
  canApprove,
}: {
  result: RepositoryScanResult;
  onReset: () => void;
  onOpenFinding: (id: string) => void;
  onOpenFindings: () => void;
  onOpenApprovals: () => void;
  canApprove: boolean;
}) {
  const clean = result.findings_ingested === 0;
  const repo = result.repository;
  const label = repo.owner ? `${repo.owner}/${repo.name}` : repo.name;

  return (
    <section className="space-y-4">
      <div className="flex items-center justify-between rounded-lg border border-emerald-900 bg-emerald-950/40 p-4">
        <div className="flex items-center gap-2">
          <CheckCircle2 className="h-5 w-5 text-emerald-400" />
          <span className="text-sm text-emerald-200">
            Scan complete — {label}
            {repo.ref ? ` @ ${repo.ref}` : ""}
          </span>
        </div>
        <button
          onClick={onReset}
          className="rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          Scan another
        </button>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Tile label="Files scanned" value={repo.file_count} />
        <Tile label="Size" value={humanBytes(repo.total_bytes)} />
        <Tile label="Profile" value={repo.scan_type} />
        <Tile
          label="Findings"
          value={result.findings_ingested}
          tone={result.findings_ingested > 0 ? "warn" : "good"}
        />
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Tile label="Approvals raised" value={result.approvals_created} tone={result.approvals_created > 0 ? "warn" : "neutral"} />
        <Tile label="Deduplicated" value={result.findings_deduplicated} />
        <Tile label="Below risk floor" value={result.findings_below_risk_floor} />
        <Tile label="Failed" value={result.findings_failed} tone={result.findings_failed > 0 ? "danger" : "neutral"} />
      </div>

      {clean ? (
        <p className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 p-4 text-sm text-slate-400">
          <ShieldCheck className="h-4 w-4 text-emerald-400" /> No findings were raised for this
          repository.
        </p>
      ) : (
        <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">Findings</h3>
            <button
              onClick={onOpenFindings}
              className="inline-flex items-center gap-1 text-xs text-sky-400 hover:text-sky-300"
            >
              <Siren className="h-3.5 w-3.5" /> Open Findings workspace
            </button>
          </div>
          <ul className="space-y-1">
            {result.finding_ids.slice(0, 20).map((id) => (
              <li key={id}>
                <button
                  onClick={() => onOpenFinding(id)}
                  className="flex w-full items-center gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-2 text-left text-xs text-slate-300 hover:border-sky-800 hover:text-sky-300"
                >
                  <Siren className="h-3.5 w-3.5 text-slate-500" />
                  <span className="font-mono">{id.slice(0, 8)}</span>
                  <span className="text-slate-600">— open finding detail</span>
                  <ArrowRight className="ml-auto h-3.5 w-3.5 text-slate-600" />
                </button>
              </li>
            ))}
          </ul>
          {result.finding_ids.length > 20 && (
            <p className="text-xs text-slate-500">
              +{result.finding_ids.length - 20} more in the Findings workspace.
            </p>
          )}

          {result.approvals_created > 0 && canApprove && (
            <button
              onClick={onOpenApprovals}
              className="inline-flex items-center gap-1.5 rounded border border-amber-800 bg-amber-950 px-3 py-1.5 text-xs text-amber-200 hover:bg-amber-900"
            >
              <ClipboardCheck className="h-3.5 w-3.5" /> {result.approvals_created} approval(s) awaiting
              a decision
            </button>
          )}
        </div>
      )}

      {result.degraded_reasons.length > 0 && (
        <p className="rounded border border-amber-900 bg-amber-950/40 p-2 text-xs text-amber-300">
          Degraded: {result.degraded_reasons.join(", ")}
        </p>
      )}
    </section>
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
      <p className={`mt-0.5 text-lg font-semibold tabular-nums ${toneStyle[tone]}`}>{value}</p>
    </div>
  );
}
