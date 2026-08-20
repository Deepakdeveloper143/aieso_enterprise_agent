import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  BellOff,
  BellRing,
  CheckCheck,
  Inbox,
  Loader2,
  Plus,
  Power,
  RefreshCw,
  Send,
  Trash2,
  TriangleAlert,
} from "lucide-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";

import { ConnectionStatus } from "../../components/ConnectionStatus";
import { SeverityBadge } from "../../components/Severity";
import { Dialog, ErrorBanner, Field, formatDateTime, inputClass } from "../../components/ui";
import { useRealTimeUpdates } from "../../hooks";
import { api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type {
  ChannelTestResult,
  CorrelatedEvent,
  NotificationChannelRecord,
  NotificationRecord,
} from "../../types";

// The config fields each channel type actually needs. Credentials are
// deliberately absent from every one of them: the API refuses a
// credential-shaped config key outright, because channel configuration is not
// encrypted and a password pasted here would end up in every backup. The
// credential goes in the vault and is referenced by name.
const CHANNEL_FIELDS: Record<string, { key: string; label: string; placeholder: string }[]> = {
  webhook: [{ key: "url", label: "URL", placeholder: "https://ops.example.com/hooks/aieso" }],
  slack: [{ key: "url", label: "Webhook URL", placeholder: "https://hooks.slack.com/services/…" }],
  teams: [{ key: "url", label: "Webhook URL", placeholder: "https://outlook.office.com/webhook/…" }],
  email: [
    { key: "host", label: "SMTP host", placeholder: "smtp.example.com" },
    { key: "port", label: "Port", placeholder: "587" },
    { key: "username", label: "Username", placeholder: "alerts@example.com" },
    { key: "from_address", label: "From", placeholder: "alerts@example.com" },
    { key: "to_addresses", label: "To (comma separated)", placeholder: "soc@example.com" },
  ],
  sms: [
    { key: "endpoint", label: "Gateway endpoint", placeholder: "https://sms.example.com/send" },
    { key: "to", label: "Number", placeholder: "+441234567890" },
  ],
  desktop: [],
};

export default function NotificationsPage() {
  const { has } = useAuth();
  const canManage = has("notification:manage");
  const { status: realtime } = useRealTimeUpdates({ enabled: true });

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Security Alert Center</h1>
          <p className="text-sm text-slate-400">
            What was raised, whether it reached anyone, and what needs attention now. Repeats are
            folded into one entry with a count rather than resent.
          </p>
        </div>
        <ConnectionStatus status={realtime} />
      </header>

      {canManage && <CoveragePanel />}

      <AlertIntelligenceSection />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,420px)]">
        <FeedSection />
        {canManage && <ChannelsSection />}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Alert intelligence — correlation, quality metrics, and pipeline health.
// Everything is real: alerts group only on a shared identifier, and untracked
// metrics are shown as "n/a", never fabricated.
// ---------------------------------------------------------------------------

function AlertIntelligenceSection() {
  const correlated = useQuery({ queryKey: ["alerts", "correlated"], queryFn: () => api.correlatedAlerts(7), refetchInterval: 30_000 });
  const metrics = useQuery({ queryKey: ["alerts", "metrics"], queryFn: () => api.alertMetrics(7), refetchInterval: 30_000 });
  const health = useQuery({ queryKey: ["alerts", "health"], queryFn: () => api.alertHealth(), refetchInterval: 30_000 });

  return (
    <section className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h2 className="text-sm font-semibold text-slate-100">Alert intelligence</h2>

      {metrics.data && (
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-6">
          <IntelTile label="Alerts (7d)" value={metrics.data.alerts_created} />
          <IntelTile label="Unacknowledged" value={metrics.data.unacknowledged} tone={metrics.data.unacknowledged > 0 ? "warn" : "neutral"} />
          <IntelTile label="Deduplicated" value={metrics.data.deduplicated_alerts} />
          <IntelTile label="Noise reduced" value={metrics.data.noise_reduced} tone="good" />
          <IntelTile label="Suppressed" value={metrics.data.suppressed_active} />
          <IntelTile label="Failed deliveries" value={metrics.data.failed_deliveries} tone={metrics.data.failed_deliveries > 0 ? "danger" : "neutral"} />
        </div>
      )}

      {health.data && (
        <div className="flex flex-wrap gap-x-6 gap-y-1 rounded border border-slate-800 bg-slate-950 p-2 text-[11px] text-slate-400">
          <span>Event bus: published {health.data.event_ingestion.published ?? "n/a"} · failed {health.data.event_ingestion.failed ?? "n/a"} · dead-letters {health.data.event_ingestion.dead_letters ?? "n/a"}</span>
          <span>Delivery: {health.data.delivery.enabled_channels}/{health.data.delivery.channels} channels · critical coverage {health.data.delivery.covers_critical ? "yes" : "no"}</span>
        </div>
      )}

      <div>
        <p className="mb-1.5 text-xs font-medium text-slate-400">
          Correlated events {correlated.data ? `(${correlated.data.correlated_count})` : ""}
        </p>
        {correlated.isLoading ? (
          <p className="text-xs text-slate-500">Loading…</p>
        ) : !correlated.data || correlated.data.correlated_count === 0 ? (
          <p className="text-xs text-slate-500">
            No correlated events. Alerts are grouped only when they share a real identifier
            (correlation id, finding, or asset) — nothing is inferred beyond that.
          </p>
        ) : (
          <div className="space-y-2">
            {correlated.data.correlated_events.map((g) => (
              <CorrelatedEventCard key={g.group_id} group={g} />
            ))}
          </div>
        )}
      </div>
    </section>
  );
}

function CorrelatedEventCard({ group }: { group: CorrelatedEvent }) {
  const [open, setOpen] = useState(false);
  const typeLabel = { correlation_id: "detection run", finding: "finding", device: "asset" }[group.correlation_type] ?? group.correlation_type;
  return (
    <div className="rounded border border-slate-800 bg-slate-950 p-3">
      <button onClick={() => setOpen((o) => !o)} className="flex w-full items-center justify-between gap-3 text-left">
        <span className="flex items-center gap-2">
          <SeverityBadge value={group.severity} />
          <span className="text-sm text-slate-200">{group.title}</span>
          <span className="text-[11px] text-slate-500">· shared {typeLabel}</span>
        </span>
        <span className="text-[11px] text-slate-500">
          {group.member_count} alerts · {group.total_occurrences} occ · {group.status}
        </span>
      </button>
      {open && (
        <ul className="mt-2 space-y-1 border-t border-slate-800/60 pt-2">
          {group.members.map((m) => (
            <li key={m.id} className="flex items-center justify-between gap-2 text-xs">
              <span className="flex items-center gap-2 text-slate-300">
                <SeverityBadge value={m.severity} /> {m.title}
              </span>
              <span className="text-[11px] text-slate-600">
                ×{m.occurrence_count}{m.acknowledged ? " · ack" : ""}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function IntelTile({ label, value, tone = "neutral" }: { label: string; value: number | string; tone?: "neutral" | "good" | "warn" | "danger" }) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100", good: "text-emerald-400", warn: "text-amber-400", danger: "text-red-400",
  };
  return (
    <div className="rounded border border-slate-800 bg-slate-950 p-2">
      <p className="text-[10px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 text-lg font-semibold tabular-nums ${toneStyle[tone]}`}>{value}</p>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------

function CoveragePanel() {
  const stats = useQuery({
    queryKey: ["notifications", "stats"],
    queryFn: () => api.notificationStats(),
    refetchInterval: 60_000,
  });

  const data = stats.data;
  if (!data) return null;

  return (
    <section className="space-y-3">
      {/*
        The single most useful thing this page can say. An organization with
        four channels, all auto-disabled or all set above the severity that
        matters, looks configured on every other screen and notifies nobody.
      */}
      {!data.covers_critical && (
        <div className="flex items-start gap-2 rounded-lg border border-red-900 bg-red-950 p-3 text-sm text-red-200">
          <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div>
            <p className="font-medium">A critical alert would not reach anyone.</p>
            <p className="mt-1 text-xs text-red-300/80">
              No enabled channel accepts critical severity. Alerts are still recorded and visible
              here, but nobody is paged.
            </p>
          </div>
        </div>
      )}

      {data.auto_disabled_channels > 0 && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-900 bg-amber-950/50 p-3 text-sm text-amber-200">
          <BellOff className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div>
            <p className="font-medium">
              {data.auto_disabled_channels} channel(s) switched off after repeated failures.
            </p>
            <p className="mt-1 text-xs text-amber-300/80">
              A channel is disabled after ten consecutive failures so a dead endpoint does not
              consume the retry budget a working one needs. Fix it, then re-enable — that also
              resets the counter.
            </p>
          </div>
        </div>
      )}

      <dl className="flex flex-wrap gap-6 rounded-lg border border-slate-800 bg-slate-900 p-4 text-xs">
        <Stat label="Channels" value={`${data.enabled_channels}/${data.channels}`} />
        <Stat label="Unacknowledged" value={data.unacknowledged} warn={data.unacknowledged > 0} />
        <Stat
          label="Failed deliveries"
          value={data.failed_deliveries}
          warn={data.failed_deliveries > 0}
        />
        <Stat
          label="Critical covered"
          value={data.covers_critical ? "yes" : "no"}
          warn={!data.covers_critical}
        />
      </dl>
    </section>
  );
}

function Stat({
  label,
  value,
  warn,
}: {
  label: string;
  value: string | number;
  warn?: boolean;
}) {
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
// Feed
// ---------------------------------------------------------------------------

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"];

function FeedSection() {
  const [unacknowledgedOnly, setUnacknowledgedOnly] = useState(true);
  const [severity, setSeverity] = useState<string>("");
  const [expanded, setExpanded] = useState<string | null>(null);

  const feed = useQuery({
    queryKey: ["notifications", "feed", unacknowledgedOnly],
    queryFn: () => api.listNotifications({ unacknowledged_only: unacknowledgedOnly, limit: 100 }),
    refetchInterval: 30_000,
  });

  const all = feed.data?.notifications ?? [];
  // Severity summary, counted from the real feed — the "what needs attention
  // now" line at the top of a SOC alert view.
  const counts = SEVERITY_ORDER.reduce<Record<string, number>>((acc, s) => {
    acc[s] = all.filter((n) => String(n.severity).toLowerCase() === s).length;
    return acc;
  }, {});
  const shown = severity ? all.filter((n) => String(n.severity).toLowerCase() === severity) : all;

  return (
    <section className="space-y-3">
      {/* Alert summary — real counts by severity. */}
      <div className="grid grid-cols-3 gap-2 sm:grid-cols-5">
        {SEVERITY_ORDER.map((s) => (
          <button
            key={s}
            onClick={() => setSeverity(severity === s ? "" : s)}
            className={`rounded-lg border p-2 text-left ${
              severity === s ? "border-sky-700 bg-sky-950/40" : "border-slate-800 bg-slate-900"
            }`}
          >
            <p className="text-[10px] uppercase tracking-wide text-slate-500">{s}</p>
            <p className={`text-lg font-semibold tabular-nums ${
              counts[s] > 0 && (s === "critical" || s === "high") ? "text-red-400" : "text-slate-200"
            }`}>{counts[s]}</p>
          </button>
        ))}
      </div>

      <div className="flex items-center justify-between gap-3">
        <h2 className="text-sm font-semibold text-slate-100">
          Alert Stream {severity && <span className="text-xs text-slate-500">· {severity} only</span>}
        </h2>
        <label className="flex items-center gap-2 text-xs text-slate-400">
          <input
            type="checkbox"
            checked={unacknowledgedOnly}
            onChange={(e) => setUnacknowledgedOnly(e.target.checked)}
            className="rounded border-slate-600 bg-slate-900"
          />
          Unacknowledged only
        </label>
      </div>

      {feed.isError && <ErrorBanner error={feed.error as Error} />}

      <div className="divide-y divide-slate-800 rounded-lg border border-slate-800">
        {feed.isLoading && (
          <p className="flex items-center justify-center gap-2 p-8 text-sm text-slate-500">
            <Loader2 className="h-5 w-5 animate-spin" /> Loading…
          </p>
        )}
        {shown.length === 0 && !feed.isLoading && (
          <p className="flex items-center justify-center gap-2 p-8 text-sm text-slate-500">
            <Inbox className="h-5 w-5" />
            {severity
              ? `No ${severity} alerts.`
              : unacknowledgedOnly
                ? "Nothing waiting to be looked at."
                : "No alerts recorded."}
          </p>
        )}
        {shown.map((notification) => (
          <NotificationRow
            key={notification.id}
            notification={notification}
            expanded={expanded === notification.id}
            onToggle={() =>
              setExpanded(expanded === notification.id ? null : notification.id)
            }
          />
        ))}
      </div>
    </section>
  );
}

function NotificationRow({
  notification,
  expanded,
  onToggle,
}: {
  notification: NotificationRecord;
  expanded: boolean;
  onToggle: () => void;
}) {
  const client = useQueryClient();
  const { has } = useAuth();
  const navigate = useNavigate();

  const acknowledge = useMutation({
    mutationFn: () => api.acknowledgeNotification(notification.id),
    onSuccess: () => client.invalidateQueries({ queryKey: ["notifications"] }),
  });

  return (
    <article className="p-3">
      <div className="flex items-start gap-3">
        <SeverityBadge value={notification.severity} />
        <div className="min-w-0 flex-1">
          <button onClick={onToggle} className="w-full text-left">
            <p className="truncate text-sm font-medium text-slate-100">{notification.title}</p>
            <p className="mt-0.5 text-xs text-slate-500">
              {notification.category} · {formatDateTime(notification.last_seen_at)}
              {notification.occurrence_count > 1 && (
                // Shown because it changes what the alert means: one failure is
                // an incident, four hundred is a loop.
                <span className="ml-2 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-slate-300">
                  ×{notification.occurrence_count}
                </span>
              )}
            </p>
          </button>

          {expanded && (
            <div className="mt-2 space-y-2">
              <p className="whitespace-pre-wrap text-sm text-slate-300">{notification.body}</p>
              {/* Real relationships — deep-link to the underlying entity. */}
              <div className="flex flex-wrap items-center gap-2 text-xs">
                {notification.finding_id && (
                  <button
                    onClick={() => navigate(`/findings/${notification.finding_id}`)}
                    className="rounded border border-slate-700 px-2 py-0.5 text-sky-400 hover:bg-slate-800"
                  >
                    View finding
                  </button>
                )}
                {notification.device_id && (
                  <button
                    onClick={() => navigate(`/endpoints/${notification.device_id}`)}
                    className="rounded border border-slate-700 px-2 py-0.5 text-sky-400 hover:bg-slate-800"
                  >
                    View asset
                  </button>
                )}
                {notification.link_path && (
                  <button
                    onClick={() => navigate(notification.link_path as string)}
                    className="rounded border border-slate-700 px-2 py-0.5 text-slate-300 hover:bg-slate-800"
                  >
                    Open
                  </button>
                )}
                {notification.correlation_id && (
                  <span className="font-mono text-slate-600">corr {notification.correlation_id.slice(0, 8)}</span>
                )}
              </div>
              {has("notification:manage") && <DeliveryList notificationId={notification.id} />}
            </div>
          )}
        </div>

        {notification.acknowledged_at ? (
          <span className="flex shrink-0 items-center gap-1 text-xs text-emerald-400">
            <CheckCheck className="h-3.5 w-3.5" /> seen
          </span>
        ) : (
          <button
            onClick={() => acknowledge.mutate()}
            disabled={acknowledge.isPending}
            className="shrink-0 rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40"
          >
            {acknowledge.isPending ? "…" : "Acknowledge"}
          </button>
        )}
      </div>
    </article>
  );
}

/**
 * Per-channel delivery outcome.
 *
 * Recorded per channel because an alert going to four channels can succeed on
 * three, and one aggregate status would have to pick a story. "Did the on-call
 * engineer actually get paged" is only answerable here.
 */
function DeliveryList({ notificationId }: { notificationId: string }) {
  const deliveries = useQuery({
    queryKey: ["notifications", "deliveries", notificationId],
    queryFn: () => api.notificationDeliveries(notificationId),
  });

  if (!deliveries.data || deliveries.data.deliveries.length === 0) {
    return <p className="text-xs text-slate-600">No delivery attempts recorded.</p>;
  }

  return (
    <ul className="space-y-1 rounded border border-slate-800 bg-slate-950 p-2">
      {deliveries.data.deliveries.map((delivery) => (
        <li key={delivery.id} className="flex items-center justify-between gap-3 text-xs">
          <span className="font-mono text-slate-500">{delivery.channel_id.slice(0, 8)}</span>
          <span
            className={
              delivery.status === "sent"
                ? "text-emerald-400"
                : delivery.status === "failed"
                  ? "text-red-400"
                  : "text-slate-400"
            }
          >
            {delivery.status}
            {delivery.attempt > 1 && ` (attempt ${delivery.attempt})`}
          </span>
          <span className="min-w-0 flex-1 truncate text-right text-slate-500">
            {delivery.error ??
              (delivery.next_retry_at
                ? `retry ${formatDateTime(delivery.next_retry_at)}`
                : `${delivery.latency_ms}ms`)}
          </span>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

function ChannelsSection() {
  const client = useQueryClient();
  const [creating, setCreating] = useState(false);
  const [testResult, setTestResult] = useState<ChannelTestResult | null>(null);

  const channels = useQuery({
    queryKey: ["notifications", "channels"],
    queryFn: () => api.listNotificationChannels(),
  });

  const retry = useMutation({
    mutationFn: () => api.retryNotifications(),
    onSuccess: () => client.invalidateQueries({ queryKey: ["notifications"] }),
  });

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-100">Delivery channels</h2>
        <div className="flex gap-2">
          <button
            onClick={() => retry.mutate()}
            disabled={retry.isPending}
            aria-label="Retry queued deliveries"
            title="Re-attempt deliveries whose backoff has elapsed"
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-2 py-1 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40"
          >
            {retry.isPending ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Retry queued
          </button>
          <button
            onClick={() => setCreating(true)}
            className="inline-flex items-center gap-1.5 rounded bg-sky-700 px-2 py-1 text-xs text-white hover:bg-sky-600"
          >
            <Plus className="h-3.5 w-3.5" /> Add
          </button>
        </div>
      </div>

      {retry.isSuccess && (
        <p className="text-xs text-slate-400">
          {retry.data.retried} delivery(s) re-attempted.
        </p>
      )}
      {channels.isError && <ErrorBanner error={channels.error as Error} />}

      <div className="space-y-2">
        {channels.data?.channels.length === 0 && (
          <p className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-sm text-slate-500">
            No channels. Alerts are recorded here but nothing leaves the console.
          </p>
        )}
        {channels.data?.channels.map((channel) => (
          <ChannelCard key={channel.id} channel={channel} onTested={setTestResult} />
        ))}
      </div>

      {creating && (
        <ChannelDialog
          availableTypes={channels.data?.available_types.map((t) => String(t.type)) ?? []}
          onClose={() => setCreating(false)}
        />
      )}
      {testResult && (
        <TestResultDialog result={testResult} onClose={() => setTestResult(null)} />
      )}
    </section>
  );
}

function ChannelCard({
  channel,
  onTested,
}: {
  channel: NotificationChannelRecord;
  onTested: (result: ChannelTestResult) => void;
}) {
  const client = useQueryClient();

  const toggle = useMutation({
    mutationFn: () =>
      api.updateNotificationChannel(channel.id, { is_enabled: !channel.is_enabled }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["notifications"] }),
  });

  const test = useMutation({
    mutationFn: () => api.testNotificationChannel(channel.id),
    onSuccess: (result) => {
      onTested(result);
      client.invalidateQueries({ queryKey: ["notifications"] });
    },
  });

  const remove = useMutation({
    mutationFn: () => api.deleteNotificationChannel(channel.id),
    onSuccess: () => client.invalidateQueries({ queryKey: ["notifications"] }),
  });

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900 p-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex items-center gap-2 text-sm font-medium text-slate-100">
            {channel.is_enabled ? (
              <BellRing className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            ) : (
              <BellOff className="h-4 w-4 text-slate-500" aria-hidden="true" />
            )}
            <span className="truncate">{channel.name}</span>
          </p>
          <p className="mt-0.5 text-xs text-slate-500">
            {channel.channel_type} · {channel.minimum_severity} and above
          </p>
        </div>
        <div className="flex shrink-0 gap-1">
          <button
            onClick={() => test.mutate()}
            disabled={test.isPending || !channel.is_enabled}
            aria-label={`Send a test message through ${channel.name}`}
            title={
              channel.is_enabled
                ? "Send a real message through this channel"
                : "Enable the channel first — testing a disabled one proves nothing"
            }
            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200 disabled:opacity-30"
          >
            {test.isPending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Send className="h-4 w-4" />
            )}
          </button>
          <button
            onClick={() => toggle.mutate()}
            disabled={toggle.isPending}
            aria-label={`${channel.is_enabled ? "Disable" : "Enable"} ${channel.name}`}
            title={channel.is_enabled ? "Disable" : "Enable (also clears the failure count)"}
            className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
          >
            <Power className="h-4 w-4" />
          </button>
          <button
            onClick={() => {
              if (
                window.confirm(
                  `Delete the channel "${channel.name}"?\n\n` +
                    "Its delivery history is kept, so what was sent during past incidents stays " +
                    "answerable.",
                )
              ) {
                remove.mutate();
              }
            }}
            className="rounded p-1.5 text-slate-400 hover:bg-red-950 hover:text-red-300"
          >
            <Trash2 className="h-4 w-4" />
          </button>
        </div>
      </div>

      {channel.credential_secret_name && (
        <p className="mt-2 text-xs text-slate-500">
          Credential:{" "}
          <code className="text-slate-400">{channel.credential_secret_name}</code> — read from the
          vault on every send, so rotating it takes effect immediately.
        </p>
      )}

      {channel.auto_disabled && (
        <p className="mt-2 rounded border border-amber-900 bg-amber-950/50 p-2 text-xs text-amber-300">
          Switched off automatically after {channel.consecutive_failures} consecutive failures.
        </p>
      )}
      {channel.last_error && !channel.auto_disabled && (
        <p className="mt-2 truncate text-xs text-red-400" title={channel.last_error}>
          {channel.last_error}
        </p>
      )}

      {(test.isError || toggle.isError || remove.isError) && (
        <ErrorBanner
          error={(test.error ?? toggle.error ?? remove.error) as Error}
          className="mt-2"
        />
      )}
    </div>
  );
}

function ChannelDialog({
  availableTypes,
  onClose,
}: {
  availableTypes: string[];
  onClose: () => void;
}) {
  const client = useQueryClient();
  const types = availableTypes.length > 0 ? availableTypes : Object.keys(CHANNEL_FIELDS);

  const [name, setName] = useState("");
  const [channelType, setChannelType] = useState(types[0] ?? "webhook");
  const [config, setConfig] = useState<Record<string, string>>({});
  const [credentialSecret, setCredentialSecret] = useState("");
  const [minimumSeverity, setMinimumSeverity] = useState("high");

  const fields = CHANNEL_FIELDS[channelType] ?? [];

  const create = useMutation({
    mutationFn: () =>
      api.createNotificationChannel({
        name: name.trim(),
        channel_type: channelType,
        config: Object.fromEntries(
          fields
            .filter((field) => config[field.key])
            .map((field) => [
              field.key,
              // Split the only list-shaped field rather than sending a string
              // the server would have to guess about.
              field.key === "to_addresses"
                ? config[field.key].split(",").map((part) => part.trim()).filter(Boolean)
                : field.key === "port"
                  ? Number(config[field.key])
                  : config[field.key],
            ]),
        ),
        credential_secret_name: credentialSecret.trim() || null,
        minimum_severity: minimumSeverity,
      }),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["notifications"] });
      onClose();
    },
  });

  return (
    <Dialog title="Add a delivery channel" onClose={onClose}>
      <Field label="Name">
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="soc-webhook"
          className={inputClass}
        />
      </Field>

      <div className="grid grid-cols-2 gap-3">
        <Field label="Type">
          <select
            value={channelType}
            onChange={(e) => {
              setChannelType(e.target.value);
              setConfig({});
            }}
            className={inputClass}
          >
            {types.map((type) => (
              <option key={type} value={type}>
                {type}
              </option>
            ))}
          </select>
        </Field>
        <Field
          label="Minimum severity"
          hint="Alerts below this are not sent through this channel."
        >
          <select
            value={minimumSeverity}
            onChange={(e) => setMinimumSeverity(e.target.value)}
            className={inputClass}
          >
            <option value="critical">critical</option>
            <option value="high">high</option>
            <option value="medium">medium</option>
            <option value="low">low</option>
            <option value="informational">informational</option>
          </select>
        </Field>
      </div>

      {fields.map((field) => (
        <Field key={field.key} label={field.label}>
          <input
            value={config[field.key] ?? ""}
            onChange={(e) => setConfig({ ...config, [field.key]: e.target.value })}
            placeholder={field.placeholder}
            className={inputClass}
          />
        </Field>
      ))}

      <Field
        label="Credential secret name (optional)"
        hint="The name of a vault secret. Never paste the credential itself — configuration is not encrypted, and the API refuses credential-shaped keys."
      >
        <input
          value={credentialSecret}
          onChange={(e) => setCredentialSecret(e.target.value)}
          placeholder="soc-webhook-token"
          className={inputClass}
        />
      </Field>

      {channelType === "sms" && (
        <p className="rounded border border-slate-800 bg-slate-950 p-2 text-xs text-slate-400">
          SMS carries the severity and title only. It reaches a device that may be unlocked on a
          desk and travels through carriers with no confidentiality guarantee.
        </p>
      )}
      {channelType === "webhook" && (
        <p className="rounded border border-slate-800 bg-slate-950 p-2 text-xs text-slate-400">
          HTTPS is required. A plain-HTTP endpoint is refused rather than downgraded.
        </p>
      )}

      {create.isError && <ErrorBanner error={create.error as Error} />}

      <div className="flex justify-end gap-2 pt-1">
        <button onClick={onClose} className="rounded px-3 py-1.5 text-sm text-slate-400">
          Cancel
        </button>
        <button
          onClick={() => create.mutate()}
          disabled={!name.trim() || create.isPending}
          className="inline-flex items-center gap-1.5 rounded bg-sky-700 px-3 py-1.5 text-sm text-white hover:bg-sky-600 disabled:opacity-40"
        >
          {create.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
          Create
        </button>
      </div>
    </Dialog>
  );
}

/**
 * What the test actually did.
 *
 * Reported honestly rather than as a green tick: a dispatch can be created and
 * still fail on this channel, and a UI that says "sent" because the request
 * returned 200 is exactly the reassurance that gets someone paged at 3am by
 * nothing at all.
 */
function TestResultDialog({
  result,
  onClose,
}: {
  result: ChannelTestResult;
  onClose: () => void;
}) {
  const delivered = result.dispatch.delivered > 0;

  return (
    <Dialog title={`Test — ${result.channel_name}`} onClose={onClose}>
      <p
        className={`rounded border p-3 text-sm ${
          delivered
            ? "border-emerald-900 bg-emerald-950 text-emerald-200"
            : "border-red-900 bg-red-950 text-red-200"
        }`}
      >
        {delivered
          ? "The message was accepted by the provider. Check that it arrived — acceptance is not receipt."
          : "Nothing was delivered."}
      </p>

      <dl className="space-y-1 text-xs text-slate-400">
        <Row label="Delivered" value={String(result.dispatch.delivered)} />
        <Row label="Failed" value={String(result.dispatch.failed)} />
        <Row label="Skipped" value={String(result.dispatch.skipped)} />
        <Row
          label="Consecutive failures"
          value={String(result.channel_consecutive_failures)}
        />
        <Row label="Last success" value={formatDateTime(result.channel_last_success_at)} />
      </dl>

      {result.channel_last_error && (
        <p className="rounded border border-red-900 bg-red-950 p-2 text-xs text-red-300">
          {result.channel_last_error}
        </p>
      )}
      {result.dispatch.errors.length > 0 && (
        <ul className="space-y-1 rounded border border-slate-800 bg-slate-950 p-2 text-xs text-slate-400">
          {result.dispatch.errors.map((error, index) => (
            <li key={index}>{error}</li>
          ))}
        </ul>
      )}

      <div className="flex justify-end">
        <button
          onClick={onClose}
          className="rounded border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800"
        >
          Close
        </button>
      </div>
    </Dialog>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex justify-between gap-2">
      <dt>{label}</dt>
      <dd className="tabular-nums text-slate-300">{value}</dd>
    </div>
  );
}
