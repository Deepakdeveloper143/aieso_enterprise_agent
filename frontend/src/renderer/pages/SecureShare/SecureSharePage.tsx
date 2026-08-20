import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  FileText,
  KeyRound,
  Loader2,
  Lock,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import { useState } from "react";

import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { CreateShareResult, RedeemResult } from "../../types";

type Tab = "send" | "receive" | "files";

const CLASSIFICATIONS = ["public", "internal", "confidential", "restricted"];
const EXPIRATIONS: [string, string][] = [["15m", "15 minutes"], ["1h", "1 hour"], ["24h", "24 hours"], ["7d", "7 days"]];

export default function SecureSharePage() {
  const [tab, setTab] = useState<Tab>("send");
  const status = useQuery({ queryKey: ["secureshare", "status"], queryFn: api.secureShareStatus });

  return (
    <div className="space-y-6">
      <header>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <ShieldCheck className="h-5 w-5 text-sky-400" /> Quantum-Safe Secure Share
        </h1>
        <p className="text-sm text-slate-400">
          Share a file protected by post-quantum cryptography — ML-KEM-768 key establishment, HKDF,
          and AES-256-GCM. The share code is never the encryption key, and keys never leave the backend.
        </p>
      </header>

      {status.data && (
        <div className="flex flex-wrap gap-x-6 gap-y-1 rounded-lg border border-slate-800 bg-slate-900 p-3 text-[11px] text-slate-400">
          <span>Crypto: <span className="text-slate-200">{status.data.crypto}</span></span>
          <span>PQC: {status.data.pqc_available ? <span className="text-emerald-400">available</span> : <span className="text-red-400">unavailable</span>}</span>
          <span>Malware scanning: <span className="text-amber-400">{status.data.malware_scanning}</span></span>
          <span>Object storage: <span className="text-amber-400">not configured (vault-backed, no public URLs)</span></span>
        </div>
      )}

      <nav className="flex gap-1 border-b border-slate-800">
        {(["send", "receive", "files"] as Tab[]).map((t) => (
          <button key={t} onClick={() => setTab(t)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm capitalize ${
              tab === t ? "border-sky-500 text-slate-100" : "border-transparent text-slate-400 hover:text-slate-200"
            }`}>
            {t === "files" ? "My files" : t}
          </button>
        ))}
      </nav>

      {tab === "send" && <SendTab />}
      {tab === "receive" && <ReceiveTab />}
      {tab === "files" && <MyFilesTab />}
    </div>
  );
}

const inputCls = "w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100 focus:border-slate-600 focus:outline-none";

// ---------------------------------------------------------------------------
// Send
// ---------------------------------------------------------------------------

function SendTab() {
  const [file, setFile] = useState<File | null>(null);
  const [recipient, setRecipient] = useState("");
  const [classification, setClassification] = useState("confidential");
  const [expiration, setExpiration] = useState("24h");
  const [maxDownloads, setMaxDownloads] = useState(1);
  const [stage, setStage] = useState<string | null>(null);
  const [result, setResult] = useState<CreateShareResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = useMutation({
    mutationFn: async () => {
      if (!file) throw new Error("Choose a file first.");
      setError(null);
      setResult(null);
      setStage("Uploading & scanning…");
      const uploaded = await api.secureShareUpload(file, classification);
      if (uploaded.blocked) {
        const s = uploaded.malware_scan.status;
        throw new Error(
          s === "malware_detected"
            ? "Malware detected. Secure sharing is blocked; the file was not encrypted or shared."
            : "Malware scanning is unavailable, so the file cannot be shared (fail-closed).",
        );
      }
      setStage("Creating secure share…");
      const share = await api.secureShareCreate(uploaded.id, { recipient, expiration, max_downloads: maxDownloads });
      setStage(null);
      setResult(share);
    },
    onError: (e) => { setStage(null); setError(e instanceof ApiError ? e.message : (e as Error).message); },
  });

  if (result) return <ShareResult result={result} onDone={() => { setResult(null); setFile(null); setRecipient(""); }} />;

  return (
    <section className="max-w-2xl space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-5">
      <label className="block">
        <span className="mb-1 block text-xs font-medium text-slate-300">File</span>
        <div className="flex items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-2 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800">
            <Upload className="h-3.5 w-3.5" /> Select file
            <input type="file" className="hidden" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          </label>
          {file && <span className="text-xs text-slate-400">{file.name} · {(file.size / 1024).toFixed(0)} KB</span>}
        </div>
      </label>

      <label className="block">
        <span className="mb-1 block text-xs font-medium text-slate-300">Recipient email</span>
        <input className={inputCls} type="email" value={recipient} placeholder="userb@company.com"
          onChange={(e) => setRecipient(e.target.value)} />
      </label>

      <div className="grid gap-3 sm:grid-cols-3">
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-slate-300">Classification</span>
          <select className={inputCls} value={classification} onChange={(e) => setClassification(e.target.value)}>
            {CLASSIFICATIONS.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-slate-300">Expiration</span>
          <select className={inputCls} value={expiration} onChange={(e) => setExpiration(e.target.value)}>
            {EXPIRATIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-slate-300">Max downloads</span>
          <input className={inputCls} type="number" min={1} max={100} value={maxDownloads}
            onChange={(e) => setMaxDownloads(Number(e.target.value))} />
        </label>
      </div>

      {error && <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-2 text-xs text-red-300"><AlertTriangle className="h-3.5 w-3.5" /> {error}</p>}

      <button onClick={() => run.mutate()} disabled={run.isPending || !file || !recipient}
        className="inline-flex items-center gap-2 rounded bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-40">
        {run.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
        {stage ?? "Secure & Share"}
      </button>
    </section>
  );
}

function ShareResult({ result, onDone }: { result: CreateShareResult; onDone: () => void }) {
  const qc = useQueryClient();
  const [copied, setCopied] = useState<string | null>(null);
  const revoke = useMutation({
    mutationFn: () => api.secureShareRevoke(result.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["secureshare"] }),
  });
  const copy = (label: string, text: string) => { navigator.clipboard?.writeText(text); setCopied(label); setTimeout(() => setCopied(null), 1500); };
  const secureLink = `${window.location.origin}/#/secure-share/receive?ref=${result.share_reference}`;

  return (
    <section className="max-w-2xl space-y-3 rounded-lg border border-emerald-900/50 bg-slate-900 p-5">
      <h2 className="flex items-center gap-2 text-sm font-semibold text-emerald-300"><Check className="h-4 w-4" /> Secure share created</h2>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-xs">
        <Row label="File" value={result.file.original_filename} />
        <Row label="Recipient" value={result.recipient_email} />
        <Row label="Classification" value={result.file.classification} />
        <Row label="PQC" value={result.crypto.kem} />
        <Row label="Encryption" value={result.crypto.cipher} />
        <Row label="Expires" value={result.expires_at ? new Date(result.expires_at).toLocaleString() : "—"} />
        <Row label="Downloads" value={String(result.max_downloads)} />
        <Row label="Recipient known" value={result.recipient_resolved ? "yes" : "no account yet"} />
      </dl>

      {!result.recipient_resolved && (
        <p className="flex items-start gap-1.5 rounded border border-amber-900/60 bg-amber-950/40 p-2 text-[11px] text-amber-300">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          No account with <span className="font-mono">{result.recipient_email}</span> exists in your organization yet.
          They can only receive this file once they sign in with an account using that exact email — otherwise the share
          cannot be redeemed by anyone.
        </p>
      )}

      <div className="rounded border border-slate-800 bg-slate-950 p-3">
        <p className="text-[11px] text-slate-500">Share Code (reference)</p>
        <p className="font-mono text-lg tracking-wider text-slate-100">{result.share_reference}</p>
        <p className="mt-2 text-[11px] text-slate-500">Redemption secret — shown once, give it to the recipient with the code</p>
        <p className="break-all font-mono text-xs text-amber-300">{result.share_secret}</p>
      </div>

      <div className="flex flex-wrap gap-2">
        <CopyBtn onClick={() => copy("code", result.share_reference)} active={copied === "code"} label="Copy code" />
        <CopyBtn onClick={() => copy("secret", result.share_secret)} active={copied === "secret"} label="Copy secret" />
        <CopyBtn onClick={() => copy("link", `${secureLink}`)} active={copied === "link"} label="Copy secure link" />
        <button onClick={() => revoke.mutate()} disabled={revoke.isPending}
          className="inline-flex items-center gap-1 rounded border border-red-900 px-3 py-1.5 text-xs text-red-300 hover:bg-red-950 disabled:opacity-40">
          <Trash2 className="h-3.5 w-3.5" /> {revoke.isSuccess ? "Revoked" : "Revoke"}
        </button>
        <button onClick={onDone} className="ml-auto rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800">Share another</button>
      </div>
      <p className="flex items-start gap-1.5 text-[11px] text-slate-500">
        <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0" /> The secure link still requires the recipient to authenticate and be authorized. The code and secret are not the encryption key.
      </p>
    </section>
  );
}

function CopyBtn({ onClick, active, label }: { onClick: () => void; active: boolean; label: string }) {
  return (
    <button onClick={onClick} className="inline-flex items-center gap-1 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800">
      {active ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />} {label}
    </button>
  );
}

// ---------------------------------------------------------------------------
// Receive
// ---------------------------------------------------------------------------

function ReceiveTab() {
  const params = new URLSearchParams(window.location.hash.split("?")[1] || "");
  const { user } = useAuth();
  const [reference, setReference] = useState(params.get("ref") ?? "");
  const [secret, setSecret] = useState("");
  const [redeemed, setRedeemed] = useState<RedeemResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  const verify = useMutation({
    mutationFn: () => api.secureShareRedeem(reference.trim(), secret.trim()),
    onSuccess: (r) => { setRedeemed(r); setError(null); },
    onError: (e) => {
      setRedeemed(null);
      // A secure file can only be received by the exact account it was addressed
      // to. Spell that out using the identity the user is signed in as — the
      // raw "you are not the recipient" 403 leaves testers guessing.
      if (e instanceof ApiError && e.code === "UNAUTHORIZED_RECIPIENT") {
        const me = user?.email ?? "the account you're signed in as";
        setError(
          `This file wasn't shared with ${me}. A secure file can only be received by the exact ` +
          `account it was addressed to — ask the sender to share it with ${me}, or sign in as the intended recipient.`,
        );
      } else {
        setError(e instanceof ApiError ? e.message : (e as Error).message);
      }
    },
  });

  const doDownload = async () => {
    if (!redeemed) return;
    setDownloading(true);
    setError(null);
    try {
      const { blob, filename } = await api.secureShareDownload(redeemed.share_id, secret.trim());
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = filename; a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Download failed.");
    } finally {
      setDownloading(false);
    }
  };

  return (
    <section className="max-w-xl space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-5">
      <h2 className="text-sm font-semibold text-slate-100">Receive a secure file</h2>
      <label className="block">
        <span className="mb-1 block text-xs font-medium text-slate-300">Share code</span>
        <input className={`${inputCls} font-mono tracking-wider`} value={reference} placeholder="A7K9-X2MP-Q4RT"
          onChange={(e) => setReference(e.target.value.toUpperCase())} />
      </label>
      <label className="block">
        <span className="mb-1 block text-xs font-medium text-slate-300">Redemption secret</span>
        <input className={`${inputCls} font-mono`} type="password" value={secret} placeholder="from the secure link / sender"
          onChange={(e) => setSecret(e.target.value)} />
      </label>

      <button onClick={() => verify.mutate()} disabled={verify.isPending || !reference || !secret}
        className="inline-flex items-center gap-2 rounded bg-sky-600 px-4 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-40">
        {verify.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />} Verify share
      </button>

      {error && <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-2 text-xs text-red-300"><AlertTriangle className="h-3.5 w-3.5" /> {error}</p>}

      {redeemed && (
        <div className="space-y-2 rounded border border-emerald-900/50 bg-slate-950 p-3">
          <p className="flex items-center gap-2 text-sm text-emerald-300"><Check className="h-4 w-4" /> Authorized</p>
          {redeemed.file && (
            <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-xs">
              <Row label="File" value={redeemed.file.original_filename} />
              <Row label="Classification" value={redeemed.file.classification} />
              <Row label="Size" value={`${(redeemed.file.size_bytes / 1024).toFixed(0)} KB`} />
              <Row label="Integrity" value={redeemed.integrity} />
              <Row label="Downloads left" value={String(redeemed.downloads_remaining)} />
            </dl>
          )}
          <button onClick={doDownload} disabled={downloading}
            className="inline-flex items-center gap-2 rounded bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-40">
            {downloading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />} Download file
          </button>
          <p className="text-[11px] text-slate-500">Integrity is verified during decryption; a tampered file is refused, never returned.</p>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// My files
// ---------------------------------------------------------------------------

function MyFilesTab() {
  const qc = useQueryClient();
  const files = useQuery({ queryKey: ["secureshare", "my-files"], queryFn: api.secureShareMyFiles });
  const revoke = useMutation({
    mutationFn: (shareId: string) => api.secureShareRevoke(shareId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["secureshare", "my-files"] }),
  });

  if (files.isLoading) return <p className="p-4 text-sm text-slate-500">Loading…</p>;
  const rows = files.data?.files ?? [];
  if (rows.length === 0) return <p className="rounded-lg border border-slate-800 bg-slate-900 p-4 text-sm text-slate-500">You have not shared any files yet.</p>;

  return (
    <div className="space-y-3">
      {rows.map((f) => (
        <div key={f.id} className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <div className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-2 text-sm font-medium text-slate-100">
              <FileText className="h-4 w-4 text-slate-500" /> {f.original_filename}
            </span>
            <span className="text-[11px] text-slate-500">{f.classification} · {f.status} · {(f.size_bytes / 1024).toFixed(0)} KB</span>
          </div>
          {f.shares.length > 0 && (
            <div className="mt-2 space-y-1">
              {f.shares.map((s) => (
                <div key={s.id} className="flex items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs">
                  <span className="text-slate-300">
                    <span className="font-mono">{s.share_reference}</span> → {s.recipient_email}
                    <span className="ml-2 text-slate-500">{s.status} · {s.downloads_used}/{s.max_downloads}</span>
                  </span>
                  {s.status !== "revoked" && (
                    <button onClick={() => revoke.mutate(s.id)} className="text-slate-500 hover:text-red-400"><Trash2 className="h-3.5 w-3.5" /></button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt className="text-slate-500">{label}</dt>
      <dd className="text-right text-slate-200">{value}</dd>
    </>
  );
}
