import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Loader2, Monitor, RefreshCw, Shield, XCircle } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { RiskGauge } from "../../components/RiskGauge";
import { SeverityBadge } from "../../components/Severity";
import { Dialog, ErrorBanner, Field, formatDateTime, inputClass } from "../../components/ui";
import { api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { ManagedDevice } from "../../types";

export default function EndpointsPage() {
  const navigate = useNavigate();
  // The open device lives in the URL, so /endpoints/{id} deep-links straight to
  // it and the command palette can jump to a specific asset.
  const { id: selectedId } = useParams<{ id?: string }>();
  const [statusFilter, setStatusFilter] = useState("");

  const devices = useQuery({
    queryKey: ["devices", statusFilter],
    queryFn: () => api.listManagedDevices({ status: statusFilter || undefined, limit: 100 }),
    refetchInterval: 30_000,
  });

  return (
    <div className="flex h-full flex-col gap-4">
      <FleetOverview />
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-6 lg:grid-cols-[minmax(0,420px)_minmax(0,1fr)]">
      <section className="flex min-h-0 flex-col">
        <header className="mb-3 flex items-center justify-between gap-3">
          <div>
            <h1 className="text-lg font-semibold text-slate-100">Asset Intelligence</h1>
            <p className="text-sm text-slate-400">
              Managed endpoints, their posture, and the fleet at a glance.
            </p>
          </div>
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => {
              setStatusFilter(e.target.value);
              navigate("/endpoints");
            }}
            className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-sm text-slate-200"
          >
            <option value="">All statuses</option>
            <option value="online">Online</option>
            <option value="offline">Offline</option>
            <option value="isolated">Isolated</option>
          </select>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto rounded-lg border border-slate-800">
          {devices.isLoading && (
            <div className="flex items-center justify-center gap-2 p-8 text-sm text-slate-500">
              <Loader2 className="h-5 w-5 animate-spin" /> Loading…
            </div>
          )}
          {devices.isError && (
            <div className="flex items-center justify-center gap-2 p-8 text-sm text-red-300">
              <AlertTriangle className="h-5 w-5" /> {(devices.error as Error).message}
            </div>
          )}
          {devices.data?.devices.length === 0 && (
            <div className="flex items-center justify-center p-8 text-sm text-slate-500">
              No devices found.
            </div>
          )}

          <ul>
            {devices.data?.devices.map((device) => (
              <DeviceRow
                key={device.id}
                device={device}
                selected={device.id === selectedId}
                onSelect={() => navigate(`/endpoints/${device.id}`)}
              />
            ))}
          </ul>
        </div>
      </section>

      <section className="min-h-0 overflow-y-auto">
        {selectedId ? (
          <DeviceDetailPanel id={selectedId} />
        ) : (
          <div className="flex h-full items-center justify-center rounded-lg border border-dashed border-slate-800 text-sm text-slate-500">
            Select an endpoint to view details and manage.
          </div>
        )}
      </section>
      </div>
    </div>
  );
}

// Fleet-level intelligence from GET /management/fleet/summary — a real,
// server-aggregated view that the per-device list cannot show. Every figure is
// a field on the response; an empty fleet reads as zeros and an em dash for the
// average, never a fabricated score.
function FleetOverview() {
  const fleet = useQuery({
    queryKey: ["fleet-summary"],
    queryFn: () => api.fleetSummary(),
    refetchInterval: 30_000,
  });

  if (fleet.isError) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-red-900 bg-red-950 p-3 text-sm text-red-300">
        <AlertTriangle className="h-4 w-4" /> {(fleet.error as Error).message}
      </div>
    );
  }

  const f = fleet.data;
  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold text-slate-100">Fleet Overview</h2>
        {fleet.isLoading && <Loader2 className="h-4 w-4 animate-spin text-slate-500" />}
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-8">
        <FleetTile label="Devices" value={f?.total_devices} />
        <FleetTile label="Online" value={f?.online} tone="good" />
        <FleetTile label="Offline" value={f?.offline} tone="muted" />
        <FleetTile label="Isolated" value={f?.isolated} tone={f && f.isolated > 0 ? "warn" : "muted"} />
        <FleetTile label="At risk" value={f?.at_risk} tone={f && f.at_risk > 0 ? "warn" : "muted"} />
        <FleetTile label="Critical" value={f?.critical} tone={f && f.critical > 0 ? "danger" : "muted"} />
        <FleetTile label="Open findings" value={f?.open_findings} />
        <FleetTile
          label="Avg score"
          value={f?.average_security_score != null ? Math.round(f.average_security_score) : undefined}
        />
      </div>
    </section>
  );
}

function FleetTile({
  label,
  value,
  tone = "neutral",
}: {
  label: string;
  value: number | undefined;
  tone?: "neutral" | "good" | "muted" | "warn" | "danger";
}) {
  const toneStyle: Record<string, string> = {
    neutral: "text-slate-100",
    good: "text-emerald-400",
    muted: "text-slate-400",
    warn: "text-amber-400",
    danger: "text-red-400",
  };
  return (
    <div className="rounded border border-slate-800 bg-slate-950 p-2.5">
      <p className="text-[11px] uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-0.5 text-lg font-semibold tabular-nums ${toneStyle[tone]}`}>
        {value != null ? value : "—"}
      </p>
    </div>
  );
}

function DeviceRow({
  device,
  selected,
  onSelect,
}: {
  device: ManagedDevice;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <li>
      <button
        onClick={onSelect}
        aria-current={selected}
        className={`w-full border-b border-slate-800 p-3 text-left hover:bg-slate-900 ${
          selected ? "bg-slate-900" : ""
        }`}
      >
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <Monitor className="h-4 w-4 text-slate-400" aria-hidden="true" />
              <p className="truncate text-sm font-medium text-slate-100">{device.hostname}</p>
            </div>
            <p className="mt-1 text-xs text-slate-500">
              {device.os_type}
              {device.agent_version && ` · ${device.agent_version}`}
            </p>
          </div>
          <div className="flex flex-col items-end gap-1">
            <StatusBadge device={device} />
            <span className="text-xs text-slate-500">
              {device.last_seen_at ? formatDateTime(device.last_seen_at) : "Never seen"}
            </span>
          </div>
        </div>
        <div className="mt-2 flex items-center gap-3 text-xs">
          <RiskGauge score={device.security_score} severity={device.risk_score > 70 ? "high" : device.risk_score > 40 ? "medium" : "low"} />
          <span className="text-slate-400">Risk: {device.risk_score.toFixed(0)}</span>
        </div>
      </button>
    </li>
  );
}

function StatusBadge({ device }: { device: ManagedDevice }) {
  if (device.is_isolated) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-amber-800 bg-amber-950 px-1.5 py-0.5 text-xs text-amber-300">
        <Shield className="h-3 w-3" aria-hidden="true" />
        Isolated
      </span>
    );
  }
  if (device.is_online) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-emerald-800 bg-emerald-950 px-1.5 py-0.5 text-xs text-emerald-300">
        <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
        Online
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-xs text-slate-400">
      <XCircle className="h-3 w-3" aria-hidden="true" />
      Offline
    </span>
  );
}

function DeviceDetailPanel({ id }: { id: string }) {
  const client = useQueryClient();
  const { has } = useAuth();
  const [revoking, setRevoking] = useState(false);

  const detail = useQuery({
    queryKey: ["device", id],
    queryFn: () => api.getManagedDevice(id),
    refetchInterval: 15_000,
  });

  const revoke = useMutation({
    mutationFn: (reason: string) => api.revokeDevice(id, reason),
    onSuccess: () => {
      client.invalidateQueries({ queryKey: ["devices"] });
      client.invalidateQueries({ queryKey: ["device", id] });
    },
  });

  if (detail.isLoading) {
    return (
      <div className="flex items-center justify-center gap-2 p-8 text-sm text-slate-500">
        <Loader2 className="h-5 w-5 animate-spin" /> Loading…
      </div>
    );
  }

  if (detail.isError) {
    return (
      <div className="flex items-center justify-center gap-2 p-8 text-sm text-red-300">
        <AlertTriangle className="h-5 w-5" /> {(detail.error as Error).message}
      </div>
    );
  }

  const device = detail.data!;

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Monitor className="h-5 w-5 text-slate-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">{device.hostname}</h2>
          </div>
          <p className="text-sm text-slate-400">{device.os_type} {device.os_version}</p>
        </div>
        <div className="flex shrink-0 gap-2">
          {has("management:revoke") && !device.is_isolated && (
            <button
              onClick={() => setRevoking(true)}
              className="inline-flex items-center gap-1.5 rounded border border-red-900 bg-red-950 px-3 py-1.5 text-sm text-red-300 hover:bg-red-900"
            >
              <Shield className="h-4 w-4" /> Revoke
            </button>
          )}
          <Link
            to="/scans"
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-1.5 text-sm text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className="h-4 w-4" /> Scan
          </Link>
        </div>
      </header>

      {revoke.isError && <ErrorBanner error={revoke.error as Error} />}

      <section className="space-y-3 rounded-lg border border-slate-800 bg-slate-900 p-4">
        <h3 className="text-sm font-semibold text-slate-100">Security posture</h3>
        <div className="grid grid-cols-2 gap-3 text-sm">
          <Stat label="Security score" value={device.security_score.toFixed(0)} />
          <Stat label="Risk score" value={device.risk_score.toFixed(0)} />
          <Stat label="Agent status" value={device.agent_status} />
          <Stat label="Agent version" value={device.agent_version || "—"} />
        </div>
        <div className="flex items-center gap-3 pt-2">
          <RiskGauge score={device.security_score} severity={device.risk_score > 70 ? "high" : device.risk_score > 40 ? "medium" : "low"} />
          <span className="text-xs text-slate-400">
            {device.is_online ? "Device is online and reporting" : "Device is offline or not reporting"}
          </span>
        </div>
      </section>

      {device.groups.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <h3 className="mb-2 text-sm font-semibold text-slate-100">Groups</h3>
          <div className="flex flex-wrap gap-2">
            {device.groups.map((group) => (
              <span
                key={group}
                className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-300"
              >
                {group}
              </span>
            ))}
          </div>
        </section>
      )}

      {device.latest_heartbeat && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-100">Latest heartbeat</h3>
          <div className="grid grid-cols-2 gap-3 text-sm">
            <Stat label="Reported at" value={formatDateTime(device.latest_heartbeat.reported_at)} />
            <Stat label="CPU" value={device.latest_heartbeat.cpu_percent ? `${device.latest_heartbeat.cpu_percent.toFixed(0)}%` : "—"} />
            <Stat label="Memory" value={device.latest_heartbeat.memory_percent ? `${device.latest_heartbeat.memory_percent.toFixed(0)}%` : "—"} />
            <Stat label="Disk" value={device.latest_heartbeat.disk_percent ? `${device.latest_heartbeat.disk_percent.toFixed(0)}%` : "—"} />
            <Stat label="Open findings" value={String(device.latest_heartbeat.open_findings)} />
            <Stat label="Pending approvals" value={String(device.latest_heartbeat.pending_approvals)} />
          </div>
          {device.latest_heartbeat.running_agents.length > 0 && (
            <div className="mt-3 pt-3 border-t border-slate-800">
              <p className="text-xs text-slate-500 mb-2">Running agents:</p>
              <div className="flex flex-wrap gap-1">
                {device.latest_heartbeat.running_agents.map((agent) => (
                  <span
                    key={agent}
                    className="rounded border border-sky-800 bg-sky-950 px-1.5 py-0.5 text-xs text-sky-300"
                  >
                    {agent}
                  </span>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {device.recent_events.length > 0 && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
          <h3 className="mb-3 text-sm font-semibold text-slate-100">Recent events</h3>
          <ul className="space-y-2">
            {device.recent_events.map((event) => (
              <li key={event.id} className="flex items-start gap-2 border-b border-slate-800 pb-2 last:border-0">
                <SeverityBadge value={event.severity} />
                <div className="min-w-0 flex-1">
                  <p className="text-sm text-slate-200">{event.title}</p>
                  <p className="text-xs text-slate-500">
                    {event.event_type}
                    {event.occurrence_count > 1 && ` · ${event.occurrence_count}×`}
                    {event.last_seen_at && ` · ${formatDateTime(event.last_seen_at)}`}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        </section>
      )}

      {revoking && (
        <Dialog title="Revoke endpoint access" onClose={() => setRevoking(false)}>
          <Field label="Reason">
            <textarea
              rows={3}
              className={inputClass}
              placeholder="Explain why this endpoint is being revoked..."
              id="revoke-reason"
            />
          </Field>
          <p className="text-xs text-slate-500">
            Revoking cuts the endpoint off from the management plane. The device record and its
            findings are kept for audit purposes.
          </p>
          <div className="flex justify-end gap-2">
            <button
              onClick={() => setRevoking(false)}
              className="rounded px-3 py-1.5 text-sm text-slate-400"
            >
              Cancel
            </button>
            <button
              onClick={() => {
                const reason = (document.getElementById("revoke-reason") as HTMLTextAreaElement)?.value;
                if (reason?.trim()) {
                  revoke.mutate(reason.trim());
                  setRevoking(false);
                }
              }}
              disabled={revoke.isPending}
              className="inline-flex items-center gap-1.5 rounded bg-red-700 px-3 py-1.5 text-sm text-white hover:bg-red-600 disabled:opacity-40"
            >
              {revoke.isPending ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" /> Revoking…
                </>
              ) : (
                "Confirm revoke"
              )}
            </button>
          </div>
        </Dialog>
      )}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-0.5 text-slate-200">{value}</dd>
    </div>
  );
}