import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Bell,
  Bot,
  Check,
  Cpu,
  Database,
  Gauge,
  Eye,
  EyeOff,
  History,
  Image as ImageIcon,
  Info,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  MessageSquare,
  Palette,
  Power,
  RadioTower,
  RotateCcw,
  Save,
  Search,
  Send,
  Settings as SettingsIcon,
  ShieldCheck,
  Sliders,
  Smartphone,
  Sparkles,
  Trash2,
} from "lucide-react";

import { ApiError, api } from "../../services/api";
import { useAuth } from "../../store/auth";
import {
  ACCENTS,
  Accent,
  Animations,
  BUILTIN_WALLPAPERS,
  BuiltinWallpaper,
  Density,
  FontSize,
  Theme,
  WallpaperFit,
  WallpaperPosition,
  useAppearance,
} from "../../store/appearance";
import type { AISettings, NotificationChannelRecord } from "../../types";

// ---------------------------------------------------------------------------
// Section registry
// ---------------------------------------------------------------------------

interface SectionDef {
  id: string;
  label: string;
  icon: typeof SettingsIcon;
  /** Backend permission the panel reads (frontend hint; the API enforces). */
  permission?: string;
  /** Search keywords beyond the label. */
  keywords: string;
}

const SECTIONS: SectionDef[] = [
  { id: "general", label: "General", icon: SettingsIcon, keywords: "application version environment about" },
  { id: "ai", label: "AI / Groq", icon: Sparkles, permission: "agent:read", keywords: "groq model llm api key temperature tokens provider" },
  { id: "database", label: "Database", icon: Database, permission: "org:manage", keywords: "postgres supabase connection pool migration" },
  { id: "security", label: "Security", icon: ShieldCheck, permission: "policy:manage", keywords: "mfa session rate limit approval auto-remediation audit prompt purify" },
  { id: "appearance", label: "Appearance", icon: Palette, keywords: "theme accent density font wallpaper background animations dark light" },
  { id: "notifications", label: "Notifications", icon: Bell, keywords: "alerts desktop in-app email delivery" },
  { id: "agents", label: "Agents", icon: Bot, permission: "agent:read", keywords: "supervisor registered agents capabilities" },
  { id: "realtime", label: "Realtime", icon: RadioTower, permission: "agent:read", keywords: "websocket heartbeat monitoring live" },
  { id: "advanced", label: "Advanced", icon: Sliders, permission: "org:manage", keywords: "debug log metrics observability cost memory evaluation management" },
  { id: "diagnostics", label: "About / Diagnostics", icon: Activity, keywords: "diagnostics health pqc status platform version" },
  { id: "history", label: "Configuration History", icon: History, permission: "audit:read", keywords: "audit changes who when correlation" },
];

export default function SettingsPage() {
  const { has } = useAuth();
  const density = useAppearance((s) => s.density);
  const fontSize = useAppearance((s) => s.fontSize);
  const [active, setActive] = useState("general");
  const [query, setQuery] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);

  // Ctrl/Cmd+K focuses the settings search.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return SECTIONS;
    return SECTIONS.filter(
      (s) => s.label.toLowerCase().includes(q) || s.keywords.includes(q) || s.keywords.split(" ").some((k) => k.startsWith(q)),
    );
  }, [query]);

  const ActivePanel = () => {
    switch (active) {
      case "general": return <GeneralSection />;
      case "ai": return <AISection canEdit={has("org:manage")} />;
      case "database": return <DatabaseSection />;
      case "security": return <SecuritySection />;
      case "appearance": return <AppearanceSection />;
      case "notifications": return <NotificationsSection />;
      case "agents": return <AgentsSection />;
      case "realtime": return <RealtimeSection />;
      case "advanced": return <AdvancedSection />;
      case "diagnostics": return <DiagnosticsSection />;
      case "history": return <HistorySection />;
      default: return null;
    }
  };

  return (
    <div className="space-y-6" data-density={density} data-font={fontSize}>
      <header>
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <SettingsIcon className="h-5 w-5" style={{ color: "var(--accent)" }} /> Settings &amp; Configuration Center
        </h1>
        <p className="text-sm text-slate-400">
          A secure control plane. Configuration reads reflect real backend state; the backend owns
          every secret and enforces every change. Nothing here edits environment variables directly.
        </p>
      </header>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[240px_minmax(0,1fr)]">
        {/* Left navigation */}
        <nav className="space-y-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-500" />
            <input
              ref={searchRef}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search settings  (Ctrl+K)"
              className="w-full rounded border border-slate-800 bg-slate-900 py-2 pl-8 pr-2 text-sm text-slate-200 placeholder:text-slate-600 focus:border-slate-600 focus:outline-none"
            />
          </div>
          <ul className="space-y-0.5">
            {filtered.map((s) => {
              const Icon = s.icon;
              const restricted = s.permission ? !has(s.permission) : false;
              return (
                <li key={s.id}>
                  <button
                    onClick={() => setActive(s.id)}
                    className={`flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-sm ${
                      active === s.id
                        ? "bg-slate-800 text-slate-100"
                        : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span className="flex-1 truncate">{s.label}</span>
                    {restricted && <Lock className="h-3 w-3 text-slate-600" />}
                  </button>
                </li>
              );
            })}
            {filtered.length === 0 && (
              <li className="px-2.5 py-2 text-xs text-slate-600">No settings match “{query}”.</li>
            )}
          </ul>
        </nav>

        {/* Content */}
        <section className="min-w-0" style={{ display: "flex", flexDirection: "column", gap: "var(--settings-gap, 1.25rem)" }}>
          <ActivePanel />
        </section>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Shared building blocks
// ---------------------------------------------------------------------------

function Panel({ title, description, children, right }: {
  title: string;
  description?: string;
  children: ReactNode;
  right?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900" style={{ padding: "var(--settings-pad, 1rem)" }}>
      <div className="mb-3 flex items-start justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
          {description && <p className="mt-0.5 text-xs text-slate-400">{description}</p>}
        </div>
        {right}
      </div>
      {children}
    </div>
  );
}

function Classification({ value }: { value?: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    runtime: { label: "RUNTIME", cls: "bg-emerald-950 text-emerald-300 border-emerald-900" },
    restart_required: { label: "RESTART REQUIRED", cls: "bg-amber-950 text-amber-300 border-amber-900" },
    read_only: { label: "READ-ONLY", cls: "bg-slate-800 text-slate-400 border-slate-700" },
  };
  const style = map[value ?? "read_only"] ?? map.read_only;
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide ${style.cls}`}>
      {style.label}
    </span>
  );
}

function Field({ label, children, hint, className = "" }: {
  label: string; children: ReactNode; hint?: string; className?: string;
}) {
  return (
    <label className={`block ${className}`}>
      <span className="mb-1 block text-xs font-medium text-slate-300">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-slate-500">{hint}</span>}
    </label>
  );
}

function KV({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b border-slate-800/60 py-1.5 last:border-0">
      <span className="text-xs text-slate-500">{label}</span>
      <span className="text-right text-xs font-medium text-slate-200">{value}</span>
    </div>
  );
}

const inputCls =
  "w-full rounded border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-sm text-slate-100 focus:border-slate-600 focus:outline-none";

function LoadError({ error }: { error: unknown }) {
  const status = error instanceof ApiError ? error.status : 0;
  const msg = error instanceof Error ? error.message : "Failed to load.";
  return (
    <Panel title={status === 403 ? "Access restricted" : "Unavailable"}>
      <p className="flex items-center gap-2 text-sm text-slate-400">
        {status === 403 ? <Lock className="h-4 w-4 text-amber-400" /> : <AlertTriangle className="h-4 w-4 text-red-400" />}
        {status === 403 ? "Your role does not grant access to this configuration." : msg}
      </p>
    </Panel>
  );
}

function Spinner() {
  return (
    <div className="flex items-center gap-2 p-4 text-sm text-slate-500">
      <Loader2 className="h-4 w-4 animate-spin" /> Loading…
    </div>
  );
}

// ---------------------------------------------------------------------------
// General
// ---------------------------------------------------------------------------

function GeneralSection() {
  const general = useQuery({ queryKey: ["settings", "general"], queryFn: api.generalSettings });
  const status = useQuery({ queryKey: ["settings", "status"], queryFn: api.settingsStatus, refetchInterval: 20_000 });

  if (general.isLoading) return <Spinner />;
  if (general.isError) return <LoadError error={general.error} />;
  const g = general.data!;

  return (
    <>
      <Panel title="Application" description="Identity of this AI-ESO deployment.">
        <div className="grid gap-x-8 sm:grid-cols-2">
          <div>
            <KV label="Application Name" value={g.application.name} />
            <KV label="Version" value={g.application.version} />
            <KV label="Environment" value={g.application.environment} />
            <KV label="API Prefix" value={<code>{g.application.api_prefix}</code>} />
          </div>
          <div>
            <KV label="Current User" value={g.current_user.email} />
            <KV label="Current Role" value={g.current_user.role} />
            <KV label="Python" value={g.runtime.python_version} />
            <KV label="Platform" value={g.runtime.system} />
          </div>
        </div>
      </Panel>

      <Panel title="Operational status" description="Live health of the backend this session is talking to." right={
        status.data ? <StatusPill ok={status.data.status === "ok"} label={status.data.status} /> : null
      }>
        {status.isLoading ? <Spinner /> : status.isError ? <LoadError error={status.error} /> : (
          <div className="grid gap-x-8 sm:grid-cols-2">
            <div>
              {Object.entries(status.data!.checks).map(([k, v]) => (
                <KV key={k} label={k} value={<span className={v === "ok" ? "text-emerald-400" : "text-red-400"}>{v}</span>} />
              ))}
            </div>
            <div>
              <KV label="Registered Agents" value={status.data!.agent_count} />
              <KV label="Platform" value={g.runtime.platform} />
            </div>
          </div>
        )}
      </Panel>
    </>
  );
}

function StatusPill({ ok, label }: { ok: boolean; label: string }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs ${
      ok ? "border-emerald-900 bg-emerald-950 text-emerald-300" : "border-amber-900 bg-amber-950 text-amber-300"
    }`}>
      <span className={`h-1.5 w-1.5 rounded-full ${ok ? "bg-emerald-400" : "bg-amber-400"}`} /> {label}
    </span>
  );
}

// ---------------------------------------------------------------------------
// AI / Groq
// ---------------------------------------------------------------------------

function AISection({ canEdit }: { canEdit: boolean }) {
  const qc = useQueryClient();
  const ai = useQuery({ queryKey: ["settings", "ai"], queryFn: api.aiSettings });
  const [form, setForm] = useState<{ model: string; temperature: string; max_tokens: string } | null>(null);
  const [testResult, setTestResult] = useState<string | null>(null);
  // The new key lives only in this component's state, only while being entered,
  // and is cleared the moment it is saved. Never persisted to localStorage.
  const [changingKey, setChangingKey] = useState(false);
  const [keyInput, setKeyInput] = useState("");
  const [showKey, setShowKey] = useState(false);

  useEffect(() => {
    if (ai.data) {
      setForm({
        model: ai.data.model,
        temperature: String(ai.data.temperature),
        max_tokens: String(ai.data.max_tokens),
      });
    }
  }, [ai.data]);

  const save = useMutation({
    mutationFn: (body: Parameters<typeof api.updateAiSettings>[0]) => api.updateAiSettings(body),
    onSuccess: (data) => {
      qc.setQueryData(["settings", "ai"], data);
      qc.invalidateQueries({ queryKey: ["settings", "history"] });
      setKeyInput("");
      setChangingKey(false);
      setShowKey(false);
    },
  });

  const test = useMutation({
    mutationFn: (model?: string) => api.testAiConnection(model),
    onSuccess: (r) => setTestResult(
      r.status === "connected"
        ? `Connected — ${r.model ?? "model"} available (${r.latency_ms ?? "?"} ms)`
        : `Failed — ${r.detail}`,
    ),
    onError: (e) => setTestResult(e instanceof Error ? e.message : "Test failed"),
  });

  if (ai.isLoading || !form) return <Spinner />;
  if (ai.isError) return <LoadError error={ai.error} />;
  const data = ai.data as AISettings;

  const keyDirty = changingKey && keyInput.trim().length > 0;
  const fieldsDirty =
    form.model !== data.model ||
    form.temperature !== String(data.temperature) ||
    form.max_tokens !== String(data.max_tokens);
  const dirty = fieldsDirty || keyDirty;

  const submit = () => {
    const body: Parameters<typeof api.updateAiSettings>[0] = {};
    if (form.model !== data.model) body.groq_model = form.model.trim();
    if (form.temperature !== String(data.temperature)) body.groq_temperature = Number(form.temperature);
    if (form.max_tokens !== String(data.max_tokens)) body.groq_max_tokens = Number(form.max_tokens);
    if (keyDirty) body.groq_api_key = keyInput.trim();
    save.mutate(body);
  };

  return (
    <>
      <Panel
        title="AI Provider"
        description="The LLM is restricted to explanation and analysis — it never executes system commands. Changes apply to the live client without a restart, so the Copilot uses the new configuration immediately."
        right={<Classification value="runtime" />}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Provider">
            <input className={inputCls} value={data.provider} readOnly />
          </Field>

          <Field
            label="Groq API Key"
            hint={
              changingKey
                ? "Validated against the provider before it is activated, then sealed server-side. Never stored in the browser."
                : "Stored sealed on the server; only a masked shape is ever returned."
            }
          >
            {!changingKey ? (
              <div className="flex items-center gap-2">
                <input className={`${inputCls} font-mono`} value={data.api_key.configured ? data.api_key.masked : "not configured"} readOnly />
                <span className={`shrink-0 rounded border px-2 py-1 text-[11px] ${
                  data.api_key.configured ? "border-emerald-900 bg-emerald-950 text-emerald-300" : "border-amber-900 bg-amber-950 text-amber-300"
                }`}>
                  {data.api_key.configured ? "Configured ✓" : "Not set"}
                </span>
                {canEdit && (
                  <button onClick={() => { setChangingKey(true); setKeyInput(""); }}
                    className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800">
                    <KeyRound className="h-3 w-3" /> Change Key
                  </button>
                )}
              </div>
            ) : (
              <div className="flex items-center gap-2">
                <input
                  className={`${inputCls} font-mono`}
                  type={showKey ? "text" : "password"}
                  value={keyInput}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Paste new Groq API key"
                  onChange={(e) => setKeyInput(e.target.value)}
                />
                <button onClick={() => setShowKey((s) => !s)} title={showKey ? "Hide" : "Show"}
                  className="shrink-0 rounded border border-slate-700 p-1.5 text-slate-300 hover:bg-slate-800">
                  {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
                <button onClick={() => { setChangingKey(false); setKeyInput(""); setShowKey(false); }}
                  className="shrink-0 rounded border border-slate-700 px-2 py-1.5 text-[11px] text-slate-300 hover:bg-slate-800">
                  Cancel
                </button>
              </div>
            )}
          </Field>

          <Field label="Model" hint="Validate against the provider before saving.">
            <div className="flex items-center gap-2">
              <input className={inputCls} value={form.model} disabled={!canEdit}
                onChange={(e) => setForm({ ...form, model: e.target.value })} />
              <button onClick={() => { setTestResult(null); test.mutate(form.model.trim()); }}
                disabled={test.isPending || !canEdit || !form.model.trim()}
                title="Check this model is available to your key"
                className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 px-2 py-1.5 text-[11px] text-slate-200 hover:bg-slate-800 disabled:opacity-40">
                <Check className="h-3 w-3" /> Validate
              </button>
            </div>
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Temperature" hint="0.0 – 2.0">
              <input className={inputCls} type="number" step="0.1" min="0" max="2" value={form.temperature} disabled={!canEdit}
                onChange={(e) => setForm({ ...form, temperature: e.target.value })} />
            </Field>
            <Field label="Max Tokens" hint="1 – 32768">
              <input className={inputCls} type="number" min="1" max="32768" value={form.max_tokens} disabled={!canEdit}
                onChange={(e) => setForm({ ...form, max_tokens: e.target.value })} />
            </Field>
          </div>
        </div>

        {save.isError && (
          <p className="mt-3 flex items-center gap-2 text-xs text-red-400">
            <AlertTriangle className="h-3.5 w-3.5" /> {(save.error as ApiError).message}
          </p>
        )}

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button onClick={submit} disabled={!canEdit || !dirty || save.isPending}
            className="inline-flex items-center gap-1.5 rounded px-3 py-1.5 text-xs font-medium text-slate-950 disabled:cursor-not-allowed disabled:opacity-40"
            style={{ background: "var(--accent)" }}>
            {save.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Save className="h-3.5 w-3.5" />} Save Changes
          </button>
          <button onClick={() => { setForm({ model: data.model, temperature: String(data.temperature), max_tokens: String(data.max_tokens) }); setChangingKey(false); setKeyInput(""); }}
            disabled={!dirty}
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40">
            <RotateCcw className="h-3.5 w-3.5" /> Cancel
          </button>
          <button onClick={() => { setTestResult(null); test.mutate(undefined); }} disabled={test.isPending || !canEdit}
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40">
            {test.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Activity className="h-3.5 w-3.5" />} Test Connection
          </button>
          {dirty && <span className="text-[11px] text-amber-400">Unsaved changes</span>}
          {!canEdit && <span className="text-[11px] text-slate-500">Editing requires the admin role.</span>}
        </div>

        {testResult && (
          <p className={`mt-3 flex items-center gap-2 rounded border p-2 text-xs ${
            testResult.startsWith("Connected") ? "border-emerald-900 bg-emerald-950 text-emerald-300" : "border-red-900 bg-red-950 text-red-300"
          }`}>
            {testResult.startsWith("Connected") ? <Check className="h-3.5 w-3.5" /> : <AlertTriangle className="h-3.5 w-3.5" />} {testResult}
          </p>
        )}
      </Panel>

      <Panel title="Active AI configuration" description="What the Security Copilot is using right now.">
        <div className="grid gap-x-8 sm:grid-cols-2">
          <div>
            <KV label="Provider" value={data.provider} />
            <KV label="Model" value={<code>{data.model}</code>} />
            <KV label="API Key" value={
              data.api_key.configured
                ? <span className="text-emerald-400">Configured <span className="font-mono text-slate-400">{data.api_key.masked}</span></span>
                : <span className="text-amber-400">Not configured</span>
            } />
            <KV label="Source" value={data.api_key.source} />
          </div>
          <div>
            <KV label="Max Tokens" value={data.max_tokens} />
            <KV label="Temperature" value={data.temperature} />
            <KV label="Key last updated" value={data.api_key.last_updated ? new Date(data.api_key.last_updated).toLocaleString() : "—"} />
            <KV label="Apply mode" value={<span className="text-emerald-400">Runtime (no restart)</span>} />
          </div>
        </div>
      </Panel>
    </>
  );
}

// ---------------------------------------------------------------------------
// Database
// ---------------------------------------------------------------------------

function DatabaseSection() {
  const db = useQuery({ queryKey: ["settings", "database"], queryFn: api.databaseStatus });
  const [testResult, setTestResult] = useState<string | null>(null);
  const test = useMutation({
    mutationFn: () => api.testDatabase(),
    onSuccess: (r) => setTestResult(
      r.status === "connected" ? `Connected — ${r.latency_ms} ms${r.server_version ? ` · ${r.server_version.split(" ")[0]}` : ""}` : `Failed — ${r.detail ?? r.reason}`,
    ),
  });

  if (db.isLoading) return <Spinner />;
  if (db.isError) return <LoadError error={db.error} />;
  const d = db.data!;

  return (
    <Panel
      title="Database"
      description="Connection configuration and live status. The password is never returned — only a masked URL."
      right={<Classification value="restart_required" />}
    >
      <div className="grid gap-x-8 sm:grid-cols-2">
        <div>
          <KV label="Driver" value={d.driver} />
          <KV label="Host" value={d.host ?? "—"} />
          <KV label="Port" value={d.port ?? "—"} />
          <KV label="Database" value={d.database ?? "—"} />
          <KV label="Migration Revision" value={<code>{d.migration_revision ?? "unknown"}</code>} />
        </div>
        <div>
          <KV label="Pool Size" value={d.pool_size} />
          <KV label="Max Overflow" value={d.max_overflow} />
          <KV label="Connect Timeout" value={`${d.connect_timeout_seconds}s`} />
          <KV label="Pool Timeout" value={`${d.pool_timeout_seconds}s`} />
          <KV label="Connection" value={
            <span className={d.connected ? "text-emerald-400" : "text-red-400"}>
              {d.connected ? `connected (${d.latency_ms} ms)` : "unreachable"}
            </span>
          } />
        </div>
      </div>
      <div className="mt-3 rounded border border-slate-800 bg-slate-950 p-2">
        <p className="text-[11px] text-slate-500">Masked connection URL</p>
        <code className="break-all text-xs text-slate-300">{d.masked_url}</code>
      </div>
      <div className="mt-4 flex items-center gap-3">
        <button onClick={() => { setTestResult(null); test.mutate(); }} disabled={test.isPending}
          className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40">
          {test.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Activity className="h-3.5 w-3.5" />} Test Database Connection
        </button>
        {testResult && <span className={`text-xs ${testResult.startsWith("Connected") ? "text-emerald-400" : "text-red-400"}`}>{testResult}</span>}
      </div>
      <p className="mt-3 flex items-center gap-1.5 text-[11px] text-amber-400/80">
        <Info className="h-3.5 w-3.5" /> Changing the database requires an application restart — it is not editable at runtime.
      </p>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------

function SecuritySection() {
  const sec = useQuery({ queryKey: ["settings", "security"], queryFn: api.securitySettings });
  if (sec.isLoading) return <Spinner />;
  if (sec.isError) return <LoadError error={sec.error} />;
  const s = sec.data!;

  return (
    <>
      <Panel title="Authentication &amp; Session" right={<Classification value="restart_required" />}>
        <div className="grid gap-x-8 sm:grid-cols-2">
          <div>
            <KV label="MFA Enabled" value={<Bool v={s.mfa.enabled} />} />
            <KV label="MFA Issuer" value={s.mfa.issuer} />
            <KV label="MFA Required Roles" value={s.mfa.required_roles.length ? s.mfa.required_roles.join(", ") : "none"} />
          </div>
          <div>
            <KV label="Access Token TTL" value={`${s.session.access_token_expire_minutes} min`} />
            <KV label="Refresh Token TTL" value={`${s.session.refresh_token_expire_days} days`} />
          </div>
        </div>
      </Panel>

      <Panel title="Edge Security" right={<Classification value="restart_required" />}>
        <div className="grid gap-x-8 sm:grid-cols-2">
          <div>
            <KV label="Edge Enabled" value={<Bool v={s.edge.enabled} />} />
            <KV label="Rate Limit (read/min)" value={s.edge.rate_limit_read_per_minute || "tier default"} />
            <KV label="Rate Limit (write/min)" value={s.edge.rate_limit_mutation_per_minute || "tier default"} />
            <KV label="Rate Limit (auth/min)" value={s.edge.rate_limit_auth_per_minute || "tier default"} />
            <KV label="HSTS" value={<Bool v={s.edge.hsts_enabled} />} />
          </div>
          <div>
            <KV label="Trusted Hosts" value={s.edge.trusted_hosts_count} />
            <KV label="IP Allowlist" value={s.edge.ip_allowlist_count} />
            <KV label="IP Denylist" value={s.edge.ip_denylist_count} />
            <KV label="Max Body" value={`${(s.edge.max_body_bytes / 1024 / 1024).toFixed(0)} MB`} />
            <KV label="Max Upload" value={`${(s.edge.max_upload_bytes / 1024 / 1024).toFixed(0)} MB`} />
          </div>
        </div>
      </Panel>

      <Panel title="Approval Workflow" description="How findings become approval requests, and who may auto-act." right={<Classification value="restart_required" />}>
        <div className="grid gap-x-8 sm:grid-cols-2">
          <div>
            <KV label="Approval Timeout" value={`${s.approval.approval_timeout_hours} h`} />
            <KV label="Min Severity" value={s.approval.min_severity} />
            <KV label="Min Risk Score" value={s.approval.min_risk_score} />
          </div>
          <div>
            <KV label="Auto-Remediation" value={<Bool v={s.approval.auto_remediate} />} />
          </div>
        </div>
        {s.approval.auto_remediate_is_high_risk && (
          <p className="mt-3 flex items-center gap-2 rounded border border-red-900 bg-red-950 p-2 text-xs text-red-300">
            <AlertTriangle className="h-4 w-4 shrink-0" />
            <span>
              <strong>Auto-remediation is high-risk.</strong> When enabled, remediation runs without human
              approval. It is environment-owned and cannot be toggled from this screen — the backend still
              enforces RBAC and MFA on every privileged action regardless.
            </span>
          </p>
        )}
      </Panel>

      <Panel title="Prompt Purify &amp; Audit" right={<Classification value="restart_required" />}>
        <div className="grid gap-x-8 sm:grid-cols-2">
          <div>
            <KV label="Prompt Purify" value={<Bool v={s.prompt_purify.enabled} />} />
            <KV label="Block on Injection" value={<Bool v={s.prompt_purify.block_on_injection} />} />
            <KV label="LLM Verification" value={<Bool v={s.prompt_purify.use_llm_verification} />} />
          </div>
          <div>
            <KV label="Audit Retention" value={`${s.audit.retention_days} days`} />
            <KV label="Audit Log Level" value={s.audit.log_level} />
          </div>
        </div>
      </Panel>

      <MalwareScannerPanel />
    </>
  );
}

function MalwareScannerPanel() {
  const status = useQuery({ queryKey: ["settings", "malware"], queryFn: api.malwareScannerStatus });
  const [testResult, setTestResult] = useState<string | null>(null);
  const test = useMutation({
    mutationFn: () => api.malwareScannerTest(),
    onSuccess: (r) => setTestResult(
      r.detection_working
        ? `EICAR detected (${r.result.detection_name ?? "signature"}) — scanner working`
        : `EICAR not detected — result: ${r.result.status}`,
    ),
    onError: (e) => setTestResult(e instanceof Error ? e.message : "Test failed"),
  });
  if (status.isLoading) return <Spinner />;
  const d = status.data;
  // healthy → green, starting → amber (up but not trustworthy yet), configured
  // but unavailable/error → red, not configured → grey.
  const stateCls = d?.available
    ? "text-emerald-400"
    : d?.status === "starting"
      ? "text-amber-400"
      : d?.configured
        ? "text-red-400"
        : "text-slate-500";
  const dbCls = d?.signature_database === "ready"
    ? "text-emerald-400"
    : d?.signature_database === "not_ready"
      ? "text-amber-400"
      : "text-slate-500";
  const checkedAt = d?.last_health_check ? new Date(d.last_health_check).toLocaleString() : "—";
  return (
    <Panel title="Malware Scanning (ClamAV)" description="Uploads to Secure Share are scanned by ClamAV. When enabled, scanning is fail-closed — an unavailable scanner blocks uploads rather than passing them." right={<Classification value="restart_required" />}>
      <div className="grid gap-x-8 sm:grid-cols-2">
        <div>
          <KV label="Provider" value={d?.provider ?? "—"} />
          <KV label="Configured" value={<Bool v={!!d?.configured} />} />
          <KV label="Status" value={<span className={stateCls}>{(d?.status ?? "unknown").toUpperCase()}</span>} />
          <KV label="Signature DB" value={<span className={dbCls}>{(d?.signature_database ?? "—").toUpperCase().replace("_", " ")}</span>} />
        </div>
        <div>
          <KV label="Available" value={<Bool v={!!d?.available} />} />
          <KV label="Version" value={d?.version ?? "—"} />
          <KV label="Fail-closed" value={<Bool v={!!d?.fail_closed} />} />
          <KV label="Last check" value={<span className="text-slate-400">{checkedAt}</span>} />
        </div>
      </div>
      {d?.status === "starting" && (
        <p className="mt-2 flex items-center gap-1.5 text-[11px] text-amber-400">
          <AlertTriangle className="h-3.5 w-3.5" /> Starting — the daemon is up but its signature database is not loaded yet; uploads still fail-closed until it is ready.
        </p>
      )}
      {!d?.configured && (
        <p className="mt-2 flex items-center gap-1.5 text-[11px] text-amber-400">
          <AlertTriangle className="h-3.5 w-3.5" /> Not configured — uploads report NOT_CONFIGURED and are never marked "clean".
        </p>
      )}
      {d?.reason && <p className="mt-1 text-[11px] text-red-400">Reason: {d.reason}</p>}
      <div className="mt-3 flex items-center gap-3">
        <button onClick={() => { setTestResult(null); test.mutate(); }} disabled={test.isPending}
          className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40">
          {test.isPending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />} Test Scanner (EICAR)
        </button>
        {testResult && <span className={`text-xs ${testResult.includes("working") ? "text-emerald-400" : "text-amber-400"}`}>{testResult}</span>}
      </div>
    </Panel>
  );
}

function Bool({ v }: { v: boolean }) {
  return <span className={v ? "text-emerald-400" : "text-slate-500"}>{v ? "Enabled" : "Disabled"}</span>;
}

// ---------------------------------------------------------------------------
// Appearance + Wallpaper (frontend-only, localStorage)
// ---------------------------------------------------------------------------

function AppearanceSection() {
  const a = useAppearance();
  const [uploadError, setUploadError] = useState<string | null>(null);

  const onUpload = (file: File) => {
    setUploadError(null);
    const allowed = ["image/png", "image/jpeg", "image/webp"];
    if (!allowed.includes(file.type)) {
      setUploadError("Only PNG, JPG, or WEBP images are supported.");
      return;
    }
    if (file.size > 4 * 1024 * 1024) {
      setUploadError("Image must be 4 MB or smaller.");
      return;
    }
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      if (img.width > 6000 || img.height > 6000) {
        URL.revokeObjectURL(url);
        setUploadError("Image dimensions must be 6000×6000 or smaller.");
        return;
      }
      // Decode succeeded — convert to a persistable data URL, then release the
      // temporary object URL.
      const reader = new FileReader();
      reader.onload = () => {
        a.setCustomImage(String(reader.result));
        a.set({ wallpaperKind: "custom" });
        URL.revokeObjectURL(url);
      };
      reader.onerror = () => { URL.revokeObjectURL(url); setUploadError("Could not read the image."); };
      reader.readAsDataURL(file);
    };
    img.onerror = () => { URL.revokeObjectURL(url); setUploadError("That file is not a valid image."); };
    img.src = url;
  };

  return (
    <>
      <Panel title="Theme &amp; Accent" description="Cosmetic preferences, stored locally on this device. No secrets, nothing sent to the server." right={<Classification value="runtime" />}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Theme">
            <select className={inputCls} value={a.theme} onChange={(e) => a.set({ theme: e.target.value as Theme })}>
              <option value="dark">Dark</option>
              <option value="light">Light</option>
              <option value="system">System</option>
            </select>
          </Field>
          <Field label="Accent Color">
            <div className="flex flex-wrap gap-2 pt-1">
              {(Object.keys(ACCENTS) as Accent[]).map((key) => (
                <button key={key} title={ACCENTS[key].label} onClick={() => a.set({ accent: key })}
                  className={`h-7 w-7 rounded-full border-2 ${a.accent === key ? "border-white" : "border-transparent"}`}
                  style={{ background: ACCENTS[key].value }} />
              ))}
            </div>
          </Field>
          <Field label="Density">
            <SegBtns<Density> value={a.density} onChange={(v) => a.set({ density: v })}
              options={[["compact", "Compact"], ["comfortable", "Comfortable"], ["spacious", "Spacious"]]} />
          </Field>
          <Field label="Font Size">
            <SegBtns<FontSize> value={a.fontSize} onChange={(v) => a.set({ fontSize: v })}
              options={[["small", "Small"], ["medium", "Medium"], ["large", "Large"]]} />
          </Field>
          <Field label="Animations">
            <SegBtns<Animations> value={a.animations} onChange={(v) => a.set({ animations: v })}
              options={[["on", "On"], ["reduced", "Reduced"], ["off", "Off"]]} />
          </Field>
        </div>
      </Panel>

      <Panel title="Wallpaper" description="A local background for the console. Built-in themes are CSS only; uploads stay on this device." right={
        <button onClick={() => a.resetAppearance()} className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800">
          <RotateCcw className="h-3 w-3" /> Reset appearance
        </button>
      }>
        <Field label="Background">
          <SegBtns value={a.wallpaperKind} onChange={(v) => a.set({ wallpaperKind: v })}
            options={[["default", "Default"], ["none", "None"], ["builtin", "Built-in"], ["custom", "Upload"]]} />
        </Field>

        {a.wallpaperKind === "builtin" && (
          <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
            {(Object.keys(BUILTIN_WALLPAPERS) as BuiltinWallpaper[]).map((key) => (
              <button key={key} onClick={() => a.set({ builtin: key })}
                className={`overflow-hidden rounded border ${a.builtin === key ? "border-white" : "border-slate-800"}`}>
                <div className="h-12" style={{ background: BUILTIN_WALLPAPERS[key].css }} />
                <div className="bg-slate-950 py-1 text-center text-[10px] text-slate-400">{BUILTIN_WALLPAPERS[key].label}</div>
              </button>
            ))}
          </div>
        )}

        {a.wallpaperKind === "custom" && (
          <div className="mt-3 space-y-2">
            <label className="inline-flex cursor-pointer items-center gap-2 rounded border border-slate-700 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800">
              <ImageIcon className="h-3.5 w-3.5" /> Choose image…
              <input type="file" accept="image/png,image/jpeg,image/webp" className="hidden"
                onChange={(e) => { const f = e.target.files?.[0]; if (f) onUpload(f); }} />
            </label>
            <span className="ml-2 text-[11px] text-slate-500">PNG / JPG / WEBP · ≤ 4 MB · ≤ 6000×6000</span>
            {uploadError && <p className="flex items-center gap-1.5 text-xs text-red-400"><AlertTriangle className="h-3.5 w-3.5" /> {uploadError}</p>}
            {a.customImage && <p className="text-[11px] text-emerald-400">Image applied.</p>}
          </div>
        )}

        {(a.wallpaperKind === "builtin" || a.wallpaperKind === "custom") && (
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            {a.wallpaperKind === "custom" && (
              <Field label="Fit">
                <select className={inputCls} value={a.wallpaperFit} onChange={(e) => a.set({ wallpaperFit: e.target.value as WallpaperFit })}>
                  <option value="cover">Cover</option>
                  <option value="contain">Contain</option>
                  <option value="fill">Fill</option>
                </select>
              </Field>
            )}
            <Field label="Position">
              <select className={inputCls} value={a.wallpaperPosition} onChange={(e) => a.set({ wallpaperPosition: e.target.value as WallpaperPosition })}>
                {["center", "top", "bottom", "left", "right"].map((p) => <option key={p} value={p}>{p}</option>)}
              </select>
            </Field>
            <Slider label="Opacity" value={a.wallpaperOpacity} min={0} max={1} step={0.05} onChange={(v) => a.set({ wallpaperOpacity: v })} />
            <Slider label="Blur (px)" value={a.wallpaperBlur} min={0} max={20} step={1} onChange={(v) => a.set({ wallpaperBlur: v })} />
            <Slider label="Overlay (readability)" value={a.wallpaperOverlay} min={0} max={1} step={0.05} onChange={(v) => a.set({ wallpaperOverlay: v })} />
          </div>
        )}
        <p className="mt-3 flex items-center gap-1.5 text-[11px] text-slate-500">
          <Info className="h-3.5 w-3.5" /> The overlay keeps security text legible over any wallpaper.
        </p>
      </Panel>
    </>
  );
}

function SegBtns<T extends string>({ value, onChange, options }: {
  value: T; onChange: (v: T) => void; options: [T, string][];
}) {
  return (
    <div className="inline-flex rounded border border-slate-800 bg-slate-950 p-0.5">
      {options.map(([val, label]) => (
        <button key={val} onClick={() => onChange(val)}
          className={`rounded px-2.5 py-1 text-xs ${value === val ? "bg-slate-700 text-slate-100" : "text-slate-400 hover:text-slate-200"}`}>
          {label}
        </button>
      ))}
    </div>
  );
}

function Slider({ label, value, min, max, step, onChange }: {
  label: string; value: number; min: number; max: number; step: number; onChange: (v: number) => void;
}) {
  return (
    <Field label={`${label} — ${value}`}>
      <input type="range" min={min} max={max} step={step} value={value}
        onChange={(e) => onChange(Number(e.target.value))} className="w-full accent-sky-500" />
    </Field>
  );
}

// ---------------------------------------------------------------------------
// Notification Delivery Center
//
// Reuses the existing backend notification infrastructure: channels are
// admin-managed and credential-backed by the vault, delivery records are real,
// and no secret is ever shown. Non-admins see their own device + display
// preferences; the channel/policy/history panels are gated on notification
// management server-side (a 403 renders as "access restricted", not fabricated
// data).
// ---------------------------------------------------------------------------

const NOTIF_KEY = "aieso.notif_prefs";
const NOTIF_EVENTS: [string, string][] = [
  ["critical", "Critical security finding"],
  ["high", "High security finding"],
  ["approvals", "Approval requests"],
  ["remediation", "Remediation completed"],
  ["verification", "Verification failed"],
  ["agent_failures", "Agent failure"],
  ["vault", "Vault failure"],
  ["pqc", "PQC failure"],
  ["repo", "Repository scan completion"],
  ["incident", "Incident creation"],
];

// The five delivery surfaces shown as a status grid, each mapped to the real
// backend channel type(s) that serve it.
const CHANNEL_SURFACES: { key: string; label: string; icon: typeof Mail; types: string[]; alwaysOn?: boolean }[] = [
  { key: "in-app", label: "In-App", icon: Bell, types: ["desktop"], alwaysOn: true },
  { key: "push", label: "Push (FCM)", icon: Smartphone, types: ["push"] },
  { key: "email", label: "Email (SES/SMTP)", icon: Mail, types: ["email"] },
  { key: "sms", label: "SMS (Twilio)", icon: MessageSquare, types: ["sms"] },
  { key: "whatsapp", label: "WhatsApp", icon: MessageSquare, types: ["whatsapp"] },
];

const SEV_ORDER = ["informational", "low", "medium", "high", "critical"];
const sevRank = (s: string) => Math.max(0, SEV_ORDER.indexOf((s || "informational").toLowerCase()));

function NotificationsSection() {
  const { has } = useAuth();
  const isAdmin = has("notification:manage");
  return (
    <>
      {isAdmin ? <ChannelDeliveryPanels /> : (
        <Panel title="Notification channels">
          <p className="flex items-center gap-2 text-sm text-slate-400">
            <Lock className="h-4 w-4 text-amber-400" /> Channel configuration, alert policy, and
            delivery history require the administrator role. Your personal device and display
            preferences are below.
          </p>
        </Panel>
      )}
      <PushDevicePanel isAdmin={isAdmin} />
      <LocalPreferencesPanel />
    </>
  );
}

function ChannelDeliveryPanels() {
  const qc = useQueryClient();
  const channelsQ = useQuery({ queryKey: ["notif", "channels"], queryFn: api.listNotificationChannels });
  const [testResult, setTestResult] = useState<Record<string, string>>({});

  const toggle = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      api.updateNotificationChannel(id, { is_enabled: enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["notif", "channels"] }),
  });
  const test = useMutation({
    mutationFn: (id: string) => api.testNotificationChannel(id),
    onSuccess: (r) =>
      setTestResult((prev) => ({
        ...prev,
        [r.channel_id]:
          r.dispatch.delivered > 0
            ? `Delivered (${r.dispatch.delivered})`
            : `Failed: ${r.channel_last_error ?? r.dispatch.errors[0] ?? "no delivery"}`,
      })),
  });

  if (channelsQ.isLoading) return <Spinner />;
  if (channelsQ.isError) return <LoadError error={channelsQ.error} />;
  const channels = channelsQ.data!.channels;

  const surfaceStatus = (surface: (typeof CHANNEL_SURFACES)[number]) => {
    if (surface.alwaysOn) return "connected";
    const ofType = channels.filter((c) => surface.types.includes(c.channel_type));
    if (ofType.some((c) => c.is_enabled && !c.auto_disabled)) return "connected";
    if (ofType.length) return "disabled";
    return "not_configured";
  };

  return (
    <>
      <Panel title="Notification Channels" description="Delivery surfaces and their live status. Secrets live in the vault — never here." right={<Classification value="runtime" />}>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {CHANNEL_SURFACES.map((s) => {
            const status = surfaceStatus(s);
            const Icon = s.icon;
            return (
              <div key={s.key} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2">
                <span className="flex items-center gap-2 text-sm text-slate-200"><Icon className="h-4 w-4 text-slate-400" /> {s.label}</span>
                <ChannelStatusBadge status={status} />
              </div>
            );
          })}
        </div>
      </Panel>

      <Panel title="Configured channels" description="Enable, disable, or send a real test message. A test dispatches at critical severity so a high-only channel does not silently skip it.">
        {channels.length === 0 ? (
          <p className="text-sm text-slate-500">No channels configured. Alerts are still recorded and visible in the Alert Center; add a channel to deliver them off-platform.</p>
        ) : (
          <div className="space-y-2">
            {channels.map((c) => (
              <div key={c.id} className="rounded border border-slate-800 bg-slate-950 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium text-slate-100">{c.name}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-400">{c.channel_type}</span>
                    <ChannelStatusBadge status={c.auto_disabled ? "auto_disabled" : c.is_enabled ? "connected" : "disabled"} />
                  </div>
                  <div className="flex items-center gap-2">
                    <button onClick={() => toggle.mutate({ id: c.id, enabled: !c.is_enabled })}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800">
                      <Power className="h-3 w-3" /> {c.is_enabled ? "Disable" : "Enable"}
                    </button>
                    <button onClick={() => test.mutate(c.id)} disabled={test.isPending || !c.is_enabled}
                      className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-200 hover:bg-slate-800 disabled:opacity-40">
                      <Send className="h-3 w-3" /> Test
                    </button>
                  </div>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-0.5 text-[11px] text-slate-500">
                  <span>Min severity: {c.minimum_severity}</span>
                  <span>Credential: {c.credential_secret_name ? "vault ✓" : "none"}</span>
                  <span>Failures: {c.consecutive_failures}</span>
                  <span>Last success: {c.last_success_at ? new Date(c.last_success_at).toLocaleString() : "—"}</span>
                </div>
                {c.last_error && <p className="mt-1 text-[11px] text-red-400">Last error: {c.last_error}</p>}
                {testResult[c.id] && (
                  <p className={`mt-1 text-[11px] ${testResult[c.id].startsWith("Delivered") ? "text-emerald-400" : "text-red-400"}`}>{testResult[c.id]}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </Panel>

      <AlertPolicyMatrix channels={channels} />
      <NotificationDiagnosticsPanel />
      <DeliveryHistoryPanel />
    </>
  );
}

function NotificationDiagnosticsPanel() {
  const q = useQuery({ queryKey: ["notif", "diagnostics"], queryFn: () => api.notificationDiagnostics(7), refetchInterval: 30_000 });
  if (q.isLoading) return <Spinner />;
  if (q.isError) return <LoadError error={q.error} />;
  const d = q.data!;
  const statusCls: Record<string, string> = {
    CONNECTED: "text-emerald-400", ERROR: "text-amber-400", DISABLED: "text-slate-500", DEAD_LETTER: "text-red-400",
  };
  return (
    <Panel title="Delivery diagnostics" description="Honest delivery state from real rows. 'Sent' means the provider accepted the message — delivered/read receipts are not tracked and are shown as n/a." right={<Classification value="read_only" />}>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
        <KV label="Today" value={d.dashboard.notifications_today} />
        <KV label="Queued" value={d.dashboard.queued} />
        <KV label="Sent" value={d.dashboard.sent} />
        <KV label="Retrying" value={d.dashboard.retrying} />
        <KV label="Failed" value={d.dashboard.failed} />
        <KV label="Delivered" value="n/a" />
        <KV label="Dead-letter ch." value={d.dashboard.dead_letter_channels} />
      </div>

      <div className="mt-3 overflow-x-auto rounded border border-slate-800">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950 text-slate-500">
            <tr>
              <th className="px-3 py-2 font-medium">Channel</th>
              <th className="px-3 py-2 font-medium">Provider</th>
              <th className="px-3 py-2 font-medium">Status</th>
              <th className="px-3 py-2 font-medium">Credential</th>
              <th className="px-3 py-2 font-medium">Failures</th>
              <th className="px-3 py-2 font-medium">Retry queue</th>
              <th className="px-3 py-2 font-medium">Last success</th>
            </tr>
          </thead>
          <tbody>
            {d.channels.length === 0 && (
              <tr><td colSpan={7} className="px-3 py-2 text-slate-500">No channels configured.</td></tr>
            )}
            {d.channels.map((c) => (
              <tr key={c.id} className="border-t border-slate-800/60">
                <td className="px-3 py-2 text-slate-200">{c.name}</td>
                <td className="px-3 py-2 text-slate-400">{c.provider}</td>
                <td className={`px-3 py-2 font-medium ${statusCls[c.status] ?? "text-slate-400"}`}>{c.status}</td>
                <td className="px-3 py-2 text-slate-400">{c.credential_configured ? "vault ✓" : "none"}</td>
                <td className="px-3 py-2 text-slate-400">{c.consecutive_failures}</td>
                <td className="px-3 py-2 text-slate-400">{c.retry_queue_depth}</td>
                <td className="px-3 py-2 text-slate-500">{c.last_success_at ? new Date(c.last_success_at).toLocaleString() : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-3">
        <p className="mb-1 text-[11px] font-medium text-slate-400">Provider coverage</p>
        <div className="flex flex-wrap gap-1.5">
          {d.channel_type_coverage.map((c) => (
            <span key={c.channel_type} className={`rounded border px-1.5 py-0.5 text-[10px] ${
              c.status === "CONNECTED" ? "border-emerald-900 bg-emerald-950 text-emerald-300" : "border-slate-700 bg-slate-900 text-slate-500"
            }`}>
              {c.channel_type}: {c.status === "CONNECTED" ? "connected" : "not configured"}
            </span>
          ))}
        </div>
      </div>

      <p className="mt-3 flex items-start gap-1.5 text-[11px] text-slate-500">
        <Info className="mt-0.5 h-3.5 w-3.5 shrink-0" />
        Not implemented (shown honestly, not faked): {d.not_available_features.join(", ")}.
      </p>
    </Panel>
  );
}

function ChannelStatusBadge({ status }: { status: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    connected: { label: "CONNECTED", cls: "border-emerald-900 bg-emerald-950 text-emerald-300" },
    disabled: { label: "DISABLED", cls: "border-slate-700 bg-slate-800 text-slate-400" },
    auto_disabled: { label: "AUTO-DISABLED", cls: "border-red-900 bg-red-950 text-red-300" },
    not_configured: { label: "NOT CONFIGURED", cls: "border-slate-700 bg-slate-900 text-slate-500" },
  };
  const s = map[status] ?? map.not_configured;
  return <span className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${s.cls}`}>{s.label}</span>;
}

function AlertPolicyMatrix({ channels }: { channels: NotificationChannelRecord[] }) {
  const severities = ["critical", "high", "medium", "low"];
  const fires = (severity: string, surface: (typeof CHANNEL_SURFACES)[number]) => {
    if (surface.alwaysOn) return true;
    return channels.some(
      (c) => surface.types.includes(c.channel_type) && c.is_enabled && !c.auto_disabled && sevRank(severity) >= sevRank(c.minimum_severity),
    );
  };
  return (
    <Panel title="Alert Policy" description="Which surfaces fire at each severity, derived from each channel's minimum severity. Change a channel's minimum severity above to retune routing." right={<Classification value="runtime" />}>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="text-slate-500">
            <tr>
              <th className="px-2 py-1.5 font-medium">Severity</th>
              {CHANNEL_SURFACES.map((s) => <th key={s.key} className="px-2 py-1.5 text-center font-medium">{s.label}</th>)}
            </tr>
          </thead>
          <tbody>
            {severities.map((sev) => (
              <tr key={sev} className="border-t border-slate-800/60">
                <td className="px-2 py-1.5 font-medium capitalize text-slate-200">{sev}</td>
                {CHANNEL_SURFACES.map((s) => (
                  <td key={s.key} className="px-2 py-1.5 text-center">
                    {fires(sev, s)
                      ? <Check className="mx-auto h-3.5 w-3.5 text-emerald-400" />
                      : <span className="text-slate-700">○</span>}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-2 flex items-center gap-1.5 text-[11px] text-slate-500">
        <Info className="h-3.5 w-3.5" /> In-app always fires — every alert is recorded and visible in the console regardless of off-platform delivery.
      </p>
    </Panel>
  );
}

function DeliveryHistoryPanel() {
  const q = useQuery({ queryKey: ["notif", "history"], queryFn: () => api.deliveryHistory(100) });
  if (q.isLoading) return <Spinner />;
  if (q.isError) return <LoadError error={q.error} />;
  const rows = q.data!.deliveries;
  const badge = (status: string, retrying: boolean) => {
    if (retrying) return "border-amber-900 bg-amber-950 text-amber-300";
    return {
      sent: "border-emerald-900 bg-emerald-950 text-emerald-300",
      failed: "border-red-900 bg-red-950 text-red-300",
      pending: "border-sky-900 bg-sky-950 text-sky-300",
      skipped: "border-slate-700 bg-slate-800 text-slate-400",
      suppressed: "border-slate-700 bg-slate-800 text-slate-400",
    }[status] ?? "border-slate-700 bg-slate-800 text-slate-400";
  };
  return (
    <Panel title="Notification History" description="Real delivery records — no fabricated status. Provider message ids and correlation ids trace a delivery without exposing content.">
      {rows.length === 0 ? (
        <p className="text-sm text-slate-500">No delivery attempts recorded yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[11px]">
            <thead className="text-slate-500">
              <tr>
                <th className="px-2 py-1.5 font-medium">Timestamp</th>
                <th className="px-2 py-1.5 font-medium">Event</th>
                <th className="px-2 py-1.5 font-medium">Sev</th>
                <th className="px-2 py-1.5 font-medium">Channel</th>
                <th className="px-2 py-1.5 font-medium">Status</th>
                <th className="px-2 py-1.5 font-medium">Provider ID</th>
                <th className="px-2 py-1.5 font-medium">Retry</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const retrying = r.status === "failed" && !!r.next_retry_at;
                return (
                  <tr key={r.id} className="border-t border-slate-800/60">
                    <td className="px-2 py-1.5 text-slate-500">{r.timestamp ? new Date(r.timestamp).toLocaleString() : "—"}</td>
                    <td className="px-2 py-1.5 text-slate-200">{r.event}</td>
                    <td className="px-2 py-1.5 capitalize text-slate-400">{r.severity}</td>
                    <td className="px-2 py-1.5 text-slate-400">{r.channel_name ?? r.channel_type ?? "—"}</td>
                    <td className="px-2 py-1.5">
                      <span className={`rounded border px-1.5 py-0.5 uppercase ${badge(r.status, retrying)}`}>
                        {retrying ? "retrying" : r.status}
                      </span>
                    </td>
                    <td className="px-2 py-1.5 font-mono text-slate-500">{r.provider_message_id ?? "—"}</td>
                    <td className="px-2 py-1.5 text-slate-400">{r.retry_count}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function PushDevicePanel({ isAdmin }: { isAdmin: boolean }) {
  const qc = useQueryClient();
  const config = useQuery({ queryKey: ["notif", "pushConfig"], queryFn: api.pushConfig });
  const devices = useQuery({ queryKey: ["notif", "pushDevices"], queryFn: api.listPushDevices, enabled: isAdmin });
  const [desktop, setDesktop] = useState<NotificationPermission | "unsupported">(
    typeof Notification === "undefined" ? "unsupported" : Notification.permission,
  );
  const del = useMutation({
    mutationFn: (id: string) => api.deletePushDevice(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["notif", "pushDevices"] }),
  });

  const requestDesktop = async () => {
    if (typeof Notification === "undefined") return;
    setDesktop(await Notification.requestPermission());
  };

  const configured = config.data?.configured ?? false;

  return (
    <Panel title="Push (Firebase Cloud Messaging)" description="Browser & desktop push. The FCM server key stays in the vault — it never reaches the browser." right={
      <ChannelStatusBadge status={configured ? "connected" : "not_configured"} />
    }>
      {!configured ? (
        <p className="flex items-start gap-2 text-sm text-slate-400">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
          <span>
            FCM is <strong>NOT CONFIGURED</strong>. Push requires a Firebase project (publishable web
            config) and an FCM server key stored in the vault, referenced by a <code>push</code> channel.
            Until then, desktop notifications below provide local alerts.
          </span>
        </p>
      ) : (
        <p className="text-sm text-emerald-400">FCM project configured. Devices registered below receive critical push alerts.</p>
      )}

      <div className="mt-3 rounded border border-slate-800 bg-slate-950 p-3">
        <p className="text-xs font-medium text-slate-300">Desktop notifications (this device)</p>
        <p className="mt-0.5 text-[11px] text-slate-500">
          {desktop === "unsupported" ? "Not supported in this environment."
            : desktop === "granted" ? "Enabled for this device."
            : "Browser/OS permission required."}
        </p>
        {desktop !== "unsupported" && desktop !== "granted" && (
          <button onClick={requestDesktop} className="mt-2 rounded border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800">
            Enable desktop notifications
          </button>
        )}
      </div>

      {isAdmin && devices.data && devices.data.devices.length > 0 && (
        <div className="mt-3">
          <p className="mb-1 text-xs font-medium text-slate-400">Registered devices</p>
          <div className="space-y-1.5">
            {devices.data.devices.map((d) => (
              <div key={d.id} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2 text-xs">
                <span className="flex items-center gap-2 text-slate-300">
                  <Smartphone className="h-3.5 w-3.5 text-slate-500" /> {d.label ?? d.platform}
                  <span className="font-mono text-slate-600">…{d.token_suffix}</span>
                  {!d.is_enabled && <span className="text-slate-600">(disabled)</span>}
                </span>
                <button onClick={() => del.mutate(d.id)} className="text-slate-500 hover:text-red-400"><Trash2 className="h-3.5 w-3.5" /></button>
              </div>
            ))}
          </div>
        </div>
      )}
    </Panel>
  );
}

function LocalPreferencesPanel() {
  const [prefs, setPrefs] = useState<Record<string, boolean>>(() => {
    try { return { ...Object.fromEntries(NOTIF_EVENTS.map(([k]) => [k, true])), ...JSON.parse(localStorage.getItem(NOTIF_KEY) || "{}") }; }
    catch { return Object.fromEntries(NOTIF_EVENTS.map(([k]) => [k, true])); }
  });
  const toggle = (k: string) => {
    const next = { ...prefs, [k]: !prefs[k] };
    setPrefs(next);
    try { localStorage.setItem(NOTIF_KEY, JSON.stringify(next)); } catch { /* non-fatal */ }
  };
  return (
    <Panel title="Alert types (this device)" description="Which alert types this device surfaces in-app. Local display preferences — the backend remains the source of every alert and its routing." right={<Classification value="runtime" />}>
      <div className="grid gap-1.5 sm:grid-cols-2">
        {NOTIF_EVENTS.map(([k, label]) => (
          <label key={k} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2">
            <span className="text-sm text-slate-200">{label}</span>
            <input type="checkbox" checked={!!prefs[k]} onChange={() => toggle(k)} className="h-4 w-4 accent-sky-500" />
          </label>
        ))}
      </div>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Agents
// ---------------------------------------------------------------------------

function AgentsSection() {
  const q = useQuery({ queryKey: ["settings", "agents"], queryFn: api.agentSettings, refetchInterval: 20_000 });
  if (q.isLoading) return <Spinner />;
  if (q.isError) return <LoadError error={q.error} />;
  const d = q.data!;

  return (
    <>
      <Panel title="Supervisor" right={<Classification value="restart_required" />}>
        <div className="grid gap-x-8 sm:grid-cols-3">
          <KV label="Registered Agents" value={d.agent_count} />
          <KV label="Max Parallel" value={d.supervisor.max_parallel} />
          <KV label="Task Timeout" value={`${d.supervisor.task_timeout_seconds}s`} />
        </div>
      </Panel>
      <Panel title="Registered agents" description="The real agents this supervisor has registered. Capabilities are backend-defined; the frontend cannot create them.">
        <div className="overflow-hidden rounded border border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950 text-slate-500">
              <tr>
                <th className="px-3 py-2 font-medium">Agent</th>
                <th className="px-3 py-2 font-medium">Instances</th>
                <th className="px-3 py-2 font-medium">Healthy</th>
                <th className="px-3 py-2 font-medium">Status</th>
                <th className="px-3 py-2 font-medium">Last Heartbeat</th>
              </tr>
            </thead>
            <tbody>
              {d.agents.map((a) => (
                <tr key={a.agent_type} className="border-t border-slate-800/60">
                  <td className="px-3 py-2 font-medium text-slate-200"><Cpu className="mr-1.5 inline h-3.5 w-3.5 text-slate-500" />{a.agent_type}</td>
                  <td className="px-3 py-2 text-slate-300">{a.instances}</td>
                  <td className="px-3 py-2"><span className={a.healthy === a.instances ? "text-emerald-400" : "text-amber-400"}>{a.healthy}/{a.instances}</span></td>
                  <td className="px-3 py-2 text-slate-300">{a.status}</td>
                  <td className="px-3 py-2 text-slate-500">{a.last_heartbeat_at ? new Date(a.last_heartbeat_at).toLocaleTimeString() : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

// ---------------------------------------------------------------------------
// Realtime
// ---------------------------------------------------------------------------

function RealtimeSection() {
  const q = useQuery({ queryKey: ["settings", "realtime"], queryFn: api.realtimeSettings });
  if (q.isLoading) return <Spinner />;
  if (q.isError) return <LoadError error={q.error} />;
  const d = q.data!;
  return (
    <Panel title="Realtime &amp; Live Monitoring" right={<Classification value="restart_required" />}>
      <div className="grid gap-x-8 sm:grid-cols-2">
        <div>
          <KV label="WebSocket Heartbeat" value={`${d.websocket.heartbeat_interval_seconds}s`} />
          <KV label="Monitoring Enabled" value={<Bool v={d.monitoring.enabled} />} />
          <KV label="Max Connection" value={`${d.monitoring.max_connection_seconds}s`} />
        </div>
        <div>
          <KV label="Management Enabled" value={<Bool v={d.management.enabled} />} />
          <KV label="Device Heartbeat" value={`${d.management.heartbeat_interval_seconds}s`} />
        </div>
      </div>
      <p className="mt-3 flex items-center gap-1.5 text-[11px] text-slate-500">
        <Gauge className="h-3.5 w-3.5" /> Live connection state (LIVE / RECONNECTING / OFFLINE) is shown by the header indicator on streaming pages.
      </p>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Advanced (read-only surfacing of platform config)
// ---------------------------------------------------------------------------

function AdvancedSection() {
  const general = useQuery({ queryKey: ["settings", "general"], queryFn: api.generalSettings });
  const sec = useQuery({ queryKey: ["settings", "security"], queryFn: api.securitySettings });
  if (general.isError) return <LoadError error={general.error} />;
  return (
    <Panel title="Advanced" description="Platform-operations configuration. Read-only here — these are environment-owned and change with a restart." right={<Classification value="read_only" />}>
      {general.data && (
        <div className="grid gap-x-8 sm:grid-cols-2">
          <KV label="Debug Mode" value={<Bool v={general.data.application.debug} />} />
          <KV label="Environment" value={general.data.application.environment} />
        </div>
      )}
      {sec.isError ? (
        <p className="mt-3 flex items-center gap-2 text-xs text-amber-400"><Lock className="h-3.5 w-3.5" /> Full platform configuration requires the admin role.</p>
      ) : sec.data && (
        <div className="mt-2 grid gap-x-8 sm:grid-cols-2">
          <KV label="Audit Log Level" value={sec.data.audit.log_level} />
          <KV label="Audit Retention" value={`${sec.data.audit.retention_days} days`} />
        </div>
      )}
      <p className="mt-3 flex items-center gap-1.5 text-[11px] text-amber-400/80">
        <AlertTriangle className="h-3.5 w-3.5" /> Dangerous platform settings are deliberately not editable from the browser.
      </p>
    </Panel>
  );
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

function DiagnosticsSection() {
  const q = useQuery({ queryKey: ["settings", "diagnostics"], queryFn: api.diagnostics, refetchInterval: 20_000 });
  if (q.isLoading) return <Spinner />;
  if (q.isError) return <LoadError error={q.error} />;
  const d = q.data!;
  return (
    <Panel title="Diagnostics" description="A subsystem-by-subsystem health board. No secrets are exposed." right={
      <div className="flex gap-1.5 text-[10px]">
        <span className="rounded bg-emerald-950 px-1.5 py-0.5 text-emerald-300">PASS {d.summary.pass}</span>
        <span className="rounded bg-amber-950 px-1.5 py-0.5 text-amber-300">WARN {d.summary.warn}</span>
        <span className="rounded bg-red-950 px-1.5 py-0.5 text-red-300">FAIL {d.summary.fail}</span>
        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-400">N/C {d.summary.not_configured}</span>
      </div>
    }>
      <div className="space-y-1.5">
        {d.checks.map((c) => (
          <div key={c.name} className="flex items-center justify-between rounded border border-slate-800 bg-slate-950 px-3 py-2">
            <div className="flex items-center gap-2">
              <StateDot state={c.state} />
              <span className="text-sm font-medium capitalize text-slate-200">{c.name.replace(/_/g, " ")}</span>
            </div>
            <span className="text-xs text-slate-500">{c.detail}</span>
          </div>
        ))}
      </div>
    </Panel>
  );
}

function StateDot({ state }: { state: string }) {
  const map: Record<string, string> = {
    pass: "bg-emerald-400", warn: "bg-amber-400", fail: "bg-red-400", not_configured: "bg-slate-600",
  };
  return <span className={`h-2 w-2 rounded-full ${map[state] ?? "bg-slate-600"}`} title={state} />;
}

// ---------------------------------------------------------------------------
// Configuration history
// ---------------------------------------------------------------------------

function HistorySection() {
  const q = useQuery({ queryKey: ["settings", "history"], queryFn: () => api.settingsHistory(50) });
  if (q.isLoading) return <Spinner />;
  if (q.isError) return <LoadError error={q.error} />;
  const entries = q.data!.entries;

  return (
    <Panel title="Configuration History" description="Drawn from the immutable audit log. Secret values are never recorded — a key change reads as “API key updated”, never as before/after values.">
      {entries.length === 0 ? (
        <p className="text-sm text-slate-500">No configuration changes recorded yet.</p>
      ) : (
        <div className="space-y-2">
          {entries.map((e) => (
            <div key={e.id} className="rounded border border-slate-800 bg-slate-950 p-3">
              <div className="flex items-center justify-between gap-3">
                <span className="text-xs font-medium text-slate-200">{e.action}</span>
                <span className="text-[11px] text-slate-500">{e.timestamp ? new Date(e.timestamp).toLocaleString() : "—"}</span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">{e.description}</p>
              <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-slate-600">
                <span>By {e.changed_by ?? "system"}</span>
                <span>· {e.outcome}</span>
                {e.correlation_id && <span>· {e.correlation_id}</span>}
              </div>
              {(e.before_state || e.after_state) && (
                <pre className="mt-2 overflow-x-auto rounded bg-slate-900 p-2 text-[11px] text-slate-400">
                  {JSON.stringify({ before: e.before_state, after: e.after_state }, null, 2)}
                </pre>
              )}
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}
