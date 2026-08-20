import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  Copy,
  Eye,
  FileLock2,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  ScrollText,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";

import {
  Dialog,
  ErrorBanner,
  Field,
  formatDate,
  formatDateTime,
  inputClass,
} from "../../components/ui";
import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type {
  ProtectedDocumentResult,
  RevealedSecret,
  SecretMetadata,
  VaultAccessLogEntry,
  VaultStats,
} from "../../types";

// Matches the server's `vault_reveal_purpose_min_length`. Checked here so the
// user is told before the request rather than after — but the server checks it
// too, because a client-side rule is a convenience, not a control.
const PURPOSE_MIN_LENGTH = 8;

// How long a revealed value stays on screen. It exists because the realistic
// leak is not an attacker — it is a credential still sitting in a window
// behind a screen share an hour after someone read it.
const REVEAL_SECONDS = 90;

type Tab = "secrets" | "log" | "documents";

export default function VaultPage() {
  const [tab, setTab] = useState<Tab>("secrets");
  const stats = useQuery({ queryKey: ["vault", "stats"], queryFn: () => api.vaultStats() });

  return (
    <div className="space-y-5">
      <header>
        <h1 className="text-lg font-semibold text-slate-100">Security Vault</h1>
        <p className="text-sm text-slate-400">
          Credentials, cryptographic keys, and protected documents. Every read is recorded with who
          asked and why.
        </p>
      </header>

      {stats.isError && <ErrorBanner error={stats.error as Error} />}
      {stats.data && <VaultOverview stats={stats.data} />}
      {stats.data && <KeyPanel />}

      <nav className="flex gap-1 border-b border-slate-800">
        <TabButton active={tab === "secrets"} onClick={() => setTab("secrets")} icon={KeyRound}>
          Secrets
        </TabButton>
        <TabButton active={tab === "log"} onClick={() => setTab("log")} icon={ScrollText}>
          Access log
        </TabButton>
        <TabButton
          active={tab === "documents"}
          onClick={() => setTab("documents")}
          icon={FileLock2}
        >
          Documents
        </TabButton>
      </nav>

      {tab === "secrets" && <SecretsTab />}
      {tab === "log" && <AccessLogTab />}
      {tab === "documents" && <DocumentsTab />}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Overview, PQC/key status, and health — all from the real vault stats.
// ---------------------------------------------------------------------------

function VaultOverview({ stats }: { stats: VaultStats }) {
  return (
    <section className="space-y-3">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <StatTile label="Secrets" value={stats.secrets} />
        <StatTile label="Documents" value={stats.protected_documents} />
        <StatTile label="Overdue rotation" value={stats.overdue_for_rotation} tone={stats.overdue_for_rotation > 0 ? "warn" : "good"} />
        <StatTile label="Stale key versions" value={stats.stale_key_versions} tone={stats.stale_key_versions > 0 ? "warn" : "good"} />
        <StatTile label="Denied reads" value={stats.denied_accesses} tone={stats.denied_accesses > 0 ? "warn" : "neutral"} />
        <StatTile label="Key version" value={stats.key_version ?? "—"} />
      </div>

      {/* Post-quantum status, stated truthfully in both directions — never
          "available" unless the backend actually reports it. */}
      <div
        className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 ${
          stats.pqc_available ? "border-emerald-900 bg-emerald-950/30" : "border-amber-900 bg-amber-950/20"
        }`}
      >
        <div className="flex items-center gap-2">
          <ShieldAlert className={`h-4 w-4 ${stats.pqc_available ? "text-emerald-400" : "text-amber-400"}`} />
          <span className="text-sm text-slate-200">
            Post-quantum:{" "}
            {stats.pqc_available ? (
              <span className="text-emerald-300">Available — {stats.key_algorithm ?? "ML-KEM-768"}</span>
            ) : (
              <span className="text-amber-300">Unavailable in this environment</span>
            )}
          </span>
        </div>
        <span className="text-xs text-slate-500">
          sealed by {stats.key_provider}
          {!stats.pqc_available && " · key rotation returns a controlled unavailable state, never a fake success"}
        </span>
      </div>
    </section>
  );
}

function StatTile({ label, value, tone = "neutral" }: { label: string; value: number | string; tone?: "neutral" | "good" | "warn" }) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100",
    good: "text-emerald-400",
    warn: "text-amber-400",
  };
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
      <p className="text-[11px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 text-lg font-semibold tabular-nums ${toneStyle[tone]}`}>{value}</p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Key rotation
// ---------------------------------------------------------------------------

function KeyPanel() {
  const client = useQueryClient();
  const stats = useQuery({ queryKey: ["vault", "stats"], queryFn: () => api.vaultStats() });

  const rotate = useMutation({
    mutationFn: () => api.rotateVaultKey(),
    onSuccess: () => client.invalidateQueries({ queryKey: ["vault"] }),
  });
  const rewrap = useMutation({
    mutationFn: () => api.rewrapVault(),
    onSuccess: () => client.invalidateQueries({ queryKey: ["vault"] }),
  });

  const data = stats.data;
  if (!data) return null;

  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <KeyRound className="h-4 w-4 text-sky-400" aria-hidden="true" />
            Key version {data.key_version ?? "—"}
          </h2>
          <p className="text-xs text-slate-500">
            {data.key_algorithm ?? "no key yet"} · sealed by {data.key_provider}
          </p>
          {!data.pqc_available && (
            <p className="text-xs text-amber-400">
              Post-quantum primitives are unavailable in this deployment; envelopes fall back to
              classical key exchange.
            </p>
          )}
        </div>

        <dl className="flex gap-6 text-xs text-slate-400">
          <Stat label="Secrets" value={data.secrets} />
          <Stat
            label="Overdue rotation"
            value={data.overdue_for_rotation}
            warn={data.overdue_for_rotation > 0}
          />
          <Stat label="Documents" value={data.protected_documents} />
          <Stat label="Denied reads" value={data.denied_accesses} warn={data.denied_accesses > 0} />
        </dl>

        <div className="flex gap-2">
          <button
            onClick={() => rotate.mutate()}
            disabled={rotate.isPending || !data.pqc_available}
            title={
              data.pqc_available
                ? undefined
                : "Post-quantum key rotation is unavailable in this environment."
            }
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            {rotate.isPending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <RefreshCw className="h-4 w-4" />
            )}
            Rotate key
          </button>
          {data.stale_key_versions > 0 && (
            <button
              onClick={() => rewrap.mutate()}
              disabled={rewrap.isPending}
              className="inline-flex items-center gap-1.5 rounded border border-sky-800 bg-sky-950 px-3 py-1.5 text-sm text-sky-200 hover:bg-sky-900 disabled:opacity-50"
            >
              {rewrap.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
              Rewrap {data.stale_key_versions}
            </button>
          )}
        </div>
      </div>

      {/* A failed rotation is shown as exactly that — never swallowed, never
          mistaken for success. The controlled PQC-unavailable case gets a plain
          message rather than the raw error payload. */}
      {rotate.isError && (
        <p className="mt-3 rounded border border-amber-900 bg-amber-950 p-2 text-xs text-amber-300">
          {(rotate.error as Error).message.includes("PQC_KEY_ROTATION_UNAVAILABLE")
            ? "Post-quantum key rotation is currently unavailable in this environment."
            : (rotate.error as Error).message}
        </p>
      )}

      {/* Said explicitly, because a half-rotated vault looks broken otherwise
          and the instinct is to keep pressing rotate. */}
      {data.stale_key_versions > 0 && (
        <p className="mt-3 rounded border border-slate-800 bg-slate-950 p-2 text-xs text-slate-400">
          {data.stale_key_versions} secret(s) are still wrapped by an earlier key. They remain
          readable — a partial rotation is a normal state. Rewrap in batches until this reaches
          zero.
        </p>
      )}

      {rotate.isError && <ErrorBanner error={rotate.error as Error} className="mt-3" />}
      {rewrap.isError && <ErrorBanner error={rewrap.error as Error} className="mt-3" />}
    </section>
  );
}

function Stat({ label, value, warn }: { label: string; value: number; warn?: boolean }) {
  return (
    <div>
      <dt className="text-slate-500">{label}</dt>
      <dd className={`text-lg tabular-nums ${warn ? "text-amber-400" : "text-slate-200"}`}>
        {value}
      </dd>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

function SecretsTab() {
  const { has } = useAuth();
  const client = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [revealing, setRevealing] = useState<string | null>(null);

  const secrets = useQuery({
    queryKey: ["vault", "secrets"],
    queryFn: () => api.listSecrets(),
  });

  const remove = useMutation({
    mutationFn: (name: string) => api.deleteSecret(name),
    onSuccess: () => client.invalidateQueries({ queryKey: ["vault"] }),
  });

  const canReveal = has("secret:reveal");

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">
          {secrets.data?.count ?? 0} secret(s). Values are never listed — only the reveal action
          decrypts one.
        </p>
        <button
          onClick={() => setCreating(true)}
          className="inline-flex items-center gap-1.5 rounded bg-sky-700 px-3 py-1.5 text-sm text-white hover:bg-sky-600"
        >
          <Plus className="h-4 w-4" /> Add secret
        </button>
      </div>

      {!canReveal && (
        <p className="rounded border border-slate-800 bg-slate-900 p-3 text-xs text-slate-400">
          Your role can store and rotate credentials but not read them back. Revealing a stored
          value is a separate permission (<code className="text-slate-300">secret:reveal</code>),
          held only by a super administrator.
        </p>
      )}

      {secrets.isError && <ErrorBanner error={secrets.error as Error} />}

      <div className="overflow-x-auto rounded-lg border border-slate-800">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
            <tr>
              <th className="px-3 py-2 font-medium">Name</th>
              <th className="px-3 py-2 font-medium">Type</th>
              <th className="px-3 py-2 font-medium">Version</th>
              <th className="px-3 py-2 font-medium">Rotated</th>
              <th className="px-3 py-2 font-medium">Reads</th>
              <th className="px-3 py-2 font-medium">Readable by</th>
              <th className="px-3 py-2" />
            </tr>
          </thead>
          <tbody>
            {secrets.isLoading && (
              <tr>
                <td colSpan={7} className="p-8 text-center text-slate-500">
                  <Loader2 className="mx-auto h-5 w-5 animate-spin" />
                </td>
              </tr>
            )}
            {secrets.data?.secrets.length === 0 && (
              <tr>
                <td colSpan={7} className="p-8 text-center text-sm text-slate-500">
                  Nothing stored yet.
                </td>
              </tr>
            )}
            {secrets.data?.secrets.map((secret) => (
              <SecretRow
                key={secret.id}
                secret={secret}
                canReveal={canReveal}
                onReveal={() => setRevealing(secret.name)}
                onDelete={() => {
                  if (
                    window.confirm(
                      `Destroy the stored value of "${secret.name}"?\n\n` +
                        "The ciphertext is erased. The record of who read it while it existed " +
                        "is kept, so the access history stays attributable.",
                    )
                  ) {
                    remove.mutate(secret.name);
                  }
                }}
              />
            ))}
          </tbody>
        </table>
      </div>

      {remove.isError && <ErrorBanner error={remove.error as Error} />}

      {creating && <SecretDialog onClose={() => setCreating(false)} />}
      {revealing && <RevealDialog name={revealing} onClose={() => setRevealing(null)} />}
    </section>
  );
}

function SecretRow({
  secret,
  canReveal,
  onReveal,
  onDelete,
}: {
  secret: SecretMetadata;
  canReveal: boolean;
  onReveal: () => void;
  onDelete: () => void;
}) {
  return (
    <tr className="border-t border-slate-800 hover:bg-slate-900/50">
      <td className="px-3 py-2">
        <div className="flex items-center gap-2">
          <span className="font-medium text-slate-200">{secret.name}</span>
          {secret.is_overdue_for_rotation && (
            <span className="rounded border border-amber-800 bg-amber-950 px-1.5 py-0.5 text-xs text-amber-300">
              overdue
            </span>
          )}
          {!secret.is_active && (
            <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">
              deleted
            </span>
          )}
        </div>
        {secret.description && (
          <p className="mt-0.5 text-xs text-slate-500">{secret.description}</p>
        )}
      </td>
      <td className="px-3 py-2 text-slate-400">{secret.secret_type}</td>
      <td className="px-3 py-2 tabular-nums text-slate-400">
        v{secret.version}
        <span className="ml-1 text-xs text-slate-600">key {secret.key_version}</span>
      </td>
      <td className="px-3 py-2 text-xs text-slate-400">{formatDate(secret.last_rotated_at)}</td>
      <td className="px-3 py-2 tabular-nums text-slate-400">{secret.access_count}</td>
      <td className="px-3 py-2 text-xs text-slate-400">
        {/* An empty allowlist is not "everyone" — it is administrator and
            above. Rendering it as blank would invert the meaning. */}
        {secret.allowed_roles.length > 0 ? secret.allowed_roles.join(", ") : "admin and above"}
      </td>
      <td className="px-3 py-2">
        <div className="flex justify-end gap-1">
          {canReveal && secret.is_active && (
            <button
              onClick={onReveal}
              aria-label={`Reveal ${secret.name}`}
              title="Reveal this value"
              className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            >
              <Eye className="h-4 w-4" />
            </button>
          )}
          {secret.is_active && (
            <button
              onClick={onDelete}
              aria-label={`Delete ${secret.name}`}
              title="Destroy this value"
              className="rounded p-1.5 text-slate-400 hover:bg-red-950 hover:text-red-300"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          )}
        </div>
      </td>
    </tr>
  );
}

function SecretDialog({ onClose }: { onClose: () => void }) {
  const client = useQueryClient();
  const [name, setName] = useState("");
  const [value, setValue] = useState("");
  const [secretType, setSecretType] = useState("generic");
  const [description, setDescription] = useState("");
  const [rotateAfterDays, setRotateAfterDays] = useState("90");

  const save = useMutation({
    mutationFn: () =>
      api.putSecret(name.trim(), {
        value,
        secret_type: secretType,
        description: description.trim() || null,
        rotate_after_days: rotateAfterDays ? Number(rotateAfterDays) : null,
      }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["vault"] });
      onClose();
    },
  });

  return (
    <Dialog title="Store a secret" onClose={onClose}>
      <p className="text-xs text-slate-400">
        Writing a name that already exists is a rotation — the version increments and the previous
        value is replaced.
      </p>

      <Field label="Name">
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="smtp-password"
          className={inputClass}
        />
      </Field>

      <Field label="Value">
        {/* type=password so the value is not left legible on screen while it is
            being pasted in an open-plan office or a screen share. */}
        <input
          type="password"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          autoComplete="new-password"
          className={inputClass}
        />
      </Field>

      <div className="grid grid-cols-2 gap-3">
        <Field label="Type">
          <select
            value={secretType}
            onChange={(e) => setSecretType(e.target.value)}
            className={inputClass}
          >
            <option value="generic">generic</option>
            <option value="password">password</option>
            <option value="api_key">api_key</option>
            <option value="token">token</option>
            <option value="certificate">certificate</option>
          </select>
        </Field>
        <Field label="Rotate after (days)">
          <input
            type="number"
            min={1}
            value={rotateAfterDays}
            onChange={(e) => setRotateAfterDays(e.target.value)}
            className={inputClass}
          />
        </Field>
      </div>

      <Field label="Description (optional)">
        <input
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          placeholder="What this credential is for"
          className={inputClass}
        />
      </Field>

      {save.isError && <ErrorBanner error={save.error as Error} />}

      <div className="flex justify-end gap-2 pt-1">
        <button onClick={onClose} className="rounded px-3 py-1.5 text-sm text-slate-400">
          Cancel
        </button>
        <button
          onClick={() => save.mutate()}
          disabled={!name.trim() || !value || save.isPending}
          className="inline-flex items-center gap-1.5 rounded bg-sky-700 px-3 py-1.5 text-sm text-white hover:bg-sky-600 disabled:opacity-40"
        >
          {save.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
          Store
        </button>
      </div>
    </Dialog>
  );
}

/**
 * The reveal flow.
 *
 * The decrypted value is held in component state and never goes near the query
 * cache — a cached credential would survive navigation, sit in devtools, and
 * be serialized by anything that snapshots the store.
 */
function RevealDialog({ name, onClose }: { name: string; onClose: () => void }) {
  const client = useQueryClient();
  const [purpose, setPurpose] = useState("");
  const [mfaCode, setMfaCode] = useState("");
  const [revealed, setRevealed] = useState<RevealedSecret | null>(null);
  const [remaining, setRemaining] = useState(REVEAL_SECONDS);
  const [copied, setCopied] = useState(false);

  const reveal = useMutation({
    mutationFn: () => api.revealSecret(name, purpose.trim(), mfaCode.trim() || undefined),
    onSuccess: (result) => {
      setRevealed(result);
      setRemaining(REVEAL_SECONDS);
      // The access log is now one entry longer, and the secret's read count
      // moved. Refetch so the page does not contradict what just happened.
      client.invalidateQueries({ queryKey: ["vault"] });
    },
  });

  useEffect(() => {
    if (!revealed) return;
    const timer = window.setInterval(() => {
      setRemaining((seconds) => {
        if (seconds <= 1) {
          window.clearInterval(timer);
          setRevealed(null);
          return 0;
        }
        return seconds - 1;
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [revealed]);

  // `mfaRequired` / `mfaEnrollmentRequired` come from the response headers, not
  // from the status. A bare 401 means an expired session and the API client
  // signs the user out on sight; these flags are how a step-up challenge stays
  // a challenge instead of ending the session the user is in the middle of.
  const error = reveal.error as ApiError | undefined;
  const needsEnrollment = error?.mfaEnrollmentRequired ?? false;
  const purposeTooShort = purpose.trim().length < PURPOSE_MIN_LENGTH;

  return (
    <Dialog title={`Reveal "${name}"`} onClose={onClose}>
      {revealed ? (
        <div className="space-y-3">
          <div className="rounded border border-amber-900 bg-amber-950/40 p-3">
            <p className="flex items-center gap-2 text-sm font-medium text-amber-200">
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              This read was recorded
            </p>
            <p className="mt-1 text-xs text-amber-300/80">
              Your account, the time, your address, and the reason you gave are now in the vault
              access log. Hidden again in {remaining}s.
            </p>
          </div>

          <div className="flex items-stretch gap-2">
            <code className="min-w-0 flex-1 overflow-x-auto rounded border border-slate-700 bg-slate-950 p-3 font-mono text-sm text-slate-100">
              {revealed.value}
            </code>
            <button
              onClick={() => {
                void navigator.clipboard.writeText(revealed.value);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 2000);
              }}
              className="flex shrink-0 items-center gap-1.5 rounded border border-slate-700 px-3 text-sm text-slate-300 hover:bg-slate-800"
            >
              {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
              {copied ? "Copied" : "Copy"}
            </button>
          </div>

          <div className="flex justify-end">
            <button
              onClick={onClose}
              className="rounded border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800"
            >
              Hide now
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-3">
          <Field label="Why is this credential needed?">
            <textarea
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              rows={2}
              placeholder="Incident INC-4417 requires the outbound webhook key."
              className={inputClass}
            />
            <p className="mt-1 text-xs text-slate-500">
              Recorded permanently in the access log. It is what makes this read explainable later
              — at least {PURPOSE_MIN_LENGTH} characters.
            </p>
          </Field>

          <Field label="Verification code">
            <input
              value={mfaCode}
              onChange={(e) => setMfaCode(e.target.value)}
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              className={inputClass}
            />
            <p className="mt-1 text-xs text-slate-500">
              From your authenticator, or a backup code. A signed-in session is not enough on its
              own: it proves someone authenticated earlier, not that you are the one asking now.
            </p>
          </Field>

          {reveal.isError && (
            <ErrorBanner
              error={reveal.error as Error}
              hint={
                needsEnrollment
                  ? "Enrol an authenticator under your account settings, then try again."
                  : undefined
              }
            />
          )}

          <div className="flex justify-end gap-2">
            <button onClick={onClose} className="rounded px-3 py-1.5 text-sm text-slate-400">
              Cancel
            </button>
            <button
              onClick={() => reveal.mutate()}
              disabled={purposeTooShort || reveal.isPending}
              className="inline-flex items-center gap-1.5 rounded bg-amber-700 px-3 py-1.5 text-sm text-white hover:bg-amber-600 disabled:opacity-40"
            >
              {reveal.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Eye className="h-4 w-4" />
              )}
              Reveal
            </button>
          </div>
        </div>
      )}
    </Dialog>
  );
}

// ---------------------------------------------------------------------------
// Access log
// ---------------------------------------------------------------------------

function AccessLogTab() {
  const [outcome, setOutcome] = useState("");

  const log = useQuery({
    queryKey: ["vault", "log", outcome],
    queryFn: () => api.vaultAccessLog({ outcome: outcome || undefined, limit: 200 }),
    refetchInterval: 30_000,
  });

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <p className="text-sm text-slate-400">
          Who read what, when, and why. Refusals are recorded as prominently as successes — a
          denied read is the more interesting event.
        </p>
        <select
          aria-label="Filter by outcome"
          value={outcome}
          onChange={(e) => setOutcome(e.target.value)}
          className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-200"
        >
          <option value="">All outcomes</option>
          <option value="success">Success</option>
          <option value="denied">Denied</option>
          <option value="not_found">Not found</option>
        </select>
      </div>

      {log.isError && <ErrorBanner error={log.error as Error} />}

      <div className="overflow-x-auto rounded-lg border border-slate-800">
        <table className="w-full text-left text-sm">
          <thead className="bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
            <tr>
              <th className="px-3 py-2 font-medium">When</th>
              <th className="px-3 py-2 font-medium">Secret</th>
              <th className="px-3 py-2 font-medium">Action</th>
              <th className="px-3 py-2 font-medium">Outcome</th>
              <th className="px-3 py-2 font-medium">Actor</th>
              <th className="px-3 py-2 font-medium">Purpose</th>
            </tr>
          </thead>
          <tbody>
            {log.data?.entries.length === 0 && (
              <tr>
                <td colSpan={6} className="p-8 text-center text-sm text-slate-500">
                  No access recorded yet.
                </td>
              </tr>
            )}
            {log.data?.entries.map((entry) => <LogRow key={entry.id} entry={entry} />)}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function LogRow({ entry }: { entry: VaultAccessLogEntry }) {
  const denied = entry.outcome === "denied";
  return (
    <tr className={`border-t border-slate-800 ${denied ? "bg-red-950/20" : ""}`}>
      <td className="whitespace-nowrap px-3 py-2 text-xs text-slate-400">
        {formatDateTime(entry.at)}
      </td>
      <td className="px-3 py-2 text-slate-300">{entry.secret_name}</td>
      <td className="px-3 py-2 text-xs text-slate-400">{entry.action}</td>
      <td className="px-3 py-2">
        <span
          className={`rounded border px-1.5 py-0.5 text-xs ${
            denied
              ? "border-red-800 bg-red-950 text-red-300"
              : entry.outcome === "success"
                ? "border-emerald-900 bg-emerald-950 text-emerald-300"
                : "border-slate-700 bg-slate-800 text-slate-400"
          }`}
        >
          {entry.outcome}
        </span>
        {entry.denial_reason && (
          <p className="mt-0.5 text-xs text-red-400/80">{entry.denial_reason}</p>
        )}
      </td>
      <td className="px-3 py-2 text-xs text-slate-400">
        {entry.actor_role ?? entry.actor_type}
        {entry.ip_address && <span className="ml-1 text-slate-600">{entry.ip_address}</span>}
      </td>
      <td className="max-w-xs px-3 py-2 text-xs text-slate-400">{entry.purpose ?? "—"}</td>
    </tr>
  );
}

// ---------------------------------------------------------------------------
// Protected documents
// ---------------------------------------------------------------------------

function DocumentsTab() {
  const [sealed, setSealed] = useState<ProtectedDocumentResult | null>(null);
  const [recoveryId, setRecoveryId] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);

  const protectDoc = useMutation({
    mutationFn: async (file: File) =>
      api.protectDocument({
        filename: file.name,
        content_base64: await toBase64(file),
        content_type: file.type || null,
        classification: "confidential",
      }),
    onSuccess: setSealed,
  });

  const recover = useMutation({
    mutationFn: () => api.recoverDocument(recoveryId.trim()),
    onSuccess: (document) => {
      // Written straight to a download rather than rendered. The point of the
      // document being protected is that its contents do not need to appear
      // on screen to be useful.
      const link = window.document.createElement("a");
      link.href = `data:${document.content_type || "application/octet-stream"};base64,${document.content_base64}`;
      link.download = document.filename;
      link.click();
    },
  });

  return (
    <section className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
        <h2 className="text-sm font-semibold text-slate-100">Seal a document</h2>
        <p className="text-xs text-slate-400">
          Encrypted with the organization key. You are given a recovery identifier once — only its
          digest is stored, so nothing can hand it back to you later.
        </p>

        <input
          ref={fileInput}
          type="file"
          onChange={(e) => {
            const file = e.target.files?.[0];
            if (file) protectDoc.mutate(file);
            e.target.value = "";
          }}
          className="block w-full text-sm text-slate-400 file:mr-3 file:rounded file:border-0 file:bg-slate-800 file:px-3 file:py-1.5 file:text-sm file:text-slate-200"
        />

        {protectDoc.isPending && (
          <p className="flex items-center gap-2 text-sm text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin" /> Sealing…
          </p>
        )}
        {protectDoc.isError && <ErrorBanner error={protectDoc.error as Error} />}

        {sealed && (
          <div className="space-y-2 rounded border border-amber-900 bg-amber-950/40 p-3">
            <p className="text-sm font-medium text-amber-200">
              Recovery identifier — shown once
            </p>
            <code className="block overflow-x-auto rounded bg-slate-950 p-2 font-mono text-sm text-amber-100">
              {sealed.recovery_id}
            </code>
            <p className="text-xs text-amber-300/80">{sealed.warning}</p>
            <button
              onClick={() => setSealed(null)}
              className="rounded border border-amber-800 px-2 py-1 text-xs text-amber-200 hover:bg-amber-900"
            >
              I have stored it
            </button>
          </div>
        )}
      </div>

      <div className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
        <h2 className="text-sm font-semibold text-slate-100">Recover a document</h2>
        <p className="text-xs text-slate-400">
          The identifier alone opens nothing — this also requires your signed-in session in the
          owning organization.
        </p>

        <input
          value={recoveryId}
          onChange={(e) => setRecoveryId(e.target.value)}
          placeholder="AIESO-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"
          className={`${inputClass} font-mono`}
        />

        <button
          onClick={() => recover.mutate()}
          disabled={!recoveryId.trim() || recover.isPending}
          className="inline-flex items-center gap-1.5 rounded bg-sky-700 px-3 py-1.5 text-sm text-white hover:bg-sky-600 disabled:opacity-40"
        >
          {recover.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
          Recover and download
        </button>

        {recover.isError && <ErrorBanner error={recover.error as Error} />}
        {recover.isSuccess && (
          <p className="text-sm text-emerald-400">
            Downloaded {recover.data.filename}. This recovery is in the access log.
          </p>
        )}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

function TabButton({
  active,
  onClick,
  icon: Icon,
  children,
}: {
  active: boolean;
  onClick: () => void;
  icon: typeof KeyRound;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      aria-current={active}
      className={`-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm ${
        active
          ? "border-sky-500 text-slate-100"
          : "border-transparent text-slate-400 hover:text-slate-200"
      }`}
    >
      <Icon className="h-4 w-4" aria-hidden="true" />
      {children}
    </button>
  );
}

function toBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result);
      // Strips the "data:...;base64," prefix the reader prepends.
      resolve(result.slice(result.indexOf(",") + 1));
    };
    reader.onerror = () => reject(reader.error ?? new Error("Could not read the file."));
    reader.readAsDataURL(file);
  });
}
