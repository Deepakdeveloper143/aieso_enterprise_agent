import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Bot,
  Boxes,
  ClipboardCheck,
  CornerDownLeft,
  Loader2,
  Monitor,
  Network,
  Search,
  Siren,
  Sparkles,
  Workflow,
} from "lucide-react";

import { api } from "../services/api";
import { useAuth } from "../store/auth";

// A global launcher. It searches real entities — findings and investigations
// fetched from the backend when the palette opens — and offers navigation
// commands. Nothing here is synthetic: an empty backend yields an empty result,
// not a placeholder. Deep entity routes do not exist, so an entity result opens
// its workspace rather than pretending to link to a row that has no URL.

interface Item {
  id: string;
  group: "Navigation" | "Findings" | "CVEs" | "Investigations" | "Approvals" | "Assets";
  label: string;
  sublabel?: string;
  icon: typeof Search;
  run: () => void;
}

const NAV_COMMANDS: { label: string; route: string; permission: string; icon: typeof Search }[] = [
  { label: "Command Center", route: "/command", permission: "finding:read", icon: Boxes },
  { label: "SOC", route: "/soc", permission: "finding:read", icon: Siren },
  { label: "Approvals", route: "/approvals", permission: "approval:read", icon: ClipboardCheck },
  { label: "Investigations", route: "/investigations", permission: "scan:read", icon: Workflow },
  { label: "Findings", route: "/findings", permission: "finding:read", icon: Siren },
  { label: "Agents", route: "/agents", permission: "agent:read", icon: Bot },
  { label: "A2A Fabric", route: "/a2a", permission: "agent:read", icon: Network },
  { label: "Security Copilot", route: "/copilot", permission: "finding:read", icon: Sparkles },
];

export default function CommandPalette() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  // Global shortcut. Cmd+K on macOS, Ctrl+K elsewhere.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      } else if (e.key === "Escape") {
        setOpen(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActive(0);
      // Focus after the element is mounted.
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  // Entities are fetched only while the palette is open, and only for what the
  // role may read. The list endpoints have no text search, so we pull a page
  // and match client-side — honest and cheap at this size.
  const findings = useQuery({
    queryKey: ["palette-findings"],
    queryFn: () => api.listFindings({ limit: 100 }),
    enabled: open && has("finding:read"),
    staleTime: 30_000,
  });
  const investigations = useQuery({
    queryKey: ["palette-investigations"],
    queryFn: () => api.listInvestigations({ limit: 50 }),
    enabled: open && has("scan:read"),
    staleTime: 30_000,
  });
  const approvals = useQuery({
    queryKey: ["palette-approvals"],
    queryFn: () => api.listApprovals("pending"),
    enabled: open && has("approval:read"),
    staleTime: 30_000,
  });
  const devices = useQuery({
    queryKey: ["palette-devices"],
    queryFn: () => api.listManagedDevices({ limit: 100 }),
    enabled: open && has("management:read"),
    staleTime: 30_000,
  });

  const items = useMemo<Item[]>(() => {
    const q = query.trim().toLowerCase();
    const match = (...fields: (string | null | undefined)[]) =>
      q === "" || fields.some((f) => f && f.toLowerCase().includes(q));

    const nav: Item[] = NAV_COMMANDS.filter((c) => has(c.permission))
      .filter((c) => match(c.label))
      .map((c) => ({
        id: `nav-${c.route}`,
        group: "Navigation",
        label: c.label,
        sublabel: c.route,
        icon: c.icon,
        run: () => navigate(c.route),
      }));

    // Only surface entity results once there is a query — an unfiltered dump of
    // 100 findings is noise, not search.
    const findingItems: Item[] =
      q === ""
        ? []
        : (findings.data?.findings ?? [])
            .filter((f) => match(f.title, f.finding_type, f.severity, f.cve_id))
            .slice(0, 8)
            .map((f) => ({
              id: `finding-${f.id}`,
              group: "Findings",
              label: f.title,
              sublabel: `${f.severity} · ${f.finding_type}`,
              icon: Siren,
              run: () => navigate(`/findings/${f.id}`),
            }));

    // CVEs are not a separate store — they are findings that carry a CVE id.
    // Reuses the findings already fetched above; no extra request.
    const cveItems: Item[] =
      q === ""
        ? []
        : (findings.data?.findings ?? [])
            .filter((f) => f.cve_id && match(f.cve_id, f.title))
            .slice(0, 6)
            .map((f) => ({
              id: `cve-${f.id}`,
              group: "CVEs",
              label: f.cve_id as string,
              sublabel: f.title,
              icon: Siren,
              run: () => navigate(`/findings/${f.id}`),
            }));

    const investigationItems: Item[] =
      q === ""
        ? []
        : (investigations.data?.investigations ?? [])
            .filter((i) => match(i.title, i.investigation_type, i.stage))
            .slice(0, 8)
            .map((i) => ({
              id: `inv-${i.id}`,
              group: "Investigations",
              label: i.title,
              sublabel: `${i.stage} · ${i.investigation_type}`,
              icon: Workflow,
              run: () => navigate(`/investigations/${i.id}`),
            }));

    const approvalItems: Item[] =
      q === ""
        ? []
        : (approvals.data?.approvals ?? [])
            .filter((a) => match(a.title, a.description, a.risk_level, a.status))
            .slice(0, 8)
            .map((a) => ({
              id: `approval-${a.id}`,
              group: "Approvals",
              label: a.title,
              sublabel: `${a.risk_level} · ${a.status}`,
              icon: ClipboardCheck,
              run: () => navigate(`/approvals/${a.id}`),
            }));

    const deviceItems: Item[] =
      q === ""
        ? []
        : (devices.data?.devices ?? [])
            .filter((d) => match(d.hostname, d.os_type, d.agent_status))
            .slice(0, 8)
            .map((d) => ({
              id: `device-${d.id}`,
              group: "Assets",
              label: d.hostname,
              sublabel: `${d.os_type} · risk ${d.risk_score.toFixed(0)}`,
              icon: Monitor,
              run: () => navigate(`/endpoints/${d.id}`),
            }));

    return [
      ...nav,
      ...findingItems,
      ...cveItems,
      ...investigationItems,
      ...approvalItems,
      ...deviceItems,
    ];
  }, [query, findings.data, investigations.data, approvals.data, devices.data, has, navigate]);

  // Keep the active index in range as the result set changes.
  useEffect(() => {
    setActive((a) => Math.min(a, Math.max(0, items.length - 1)));
  }, [items.length]);

  if (!open) return null;

  const activate = (item: Item | undefined) => {
    if (!item) return;
    item.run();
    setOpen(false);
  };

  const onInputKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, items.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      activate(items[active]);
    }
  };

  const loading =
    (findings.isLoading && has("finding:read")) ||
    (investigations.isLoading && has("scan:read")) ||
    (approvals.isLoading && has("approval:read")) ||
    (devices.isLoading && has("management:read"));

  // Render grouped, but keep one running flat index so keyboard selection lines
  // up with what is shown.
  let flatIndex = -1;
  const groups: Item["group"][] = [
    "Navigation",
    "Findings",
    "CVEs",
    "Investigations",
    "Approvals",
    "Assets",
  ];

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 pt-[12vh]"
      onClick={() => setOpen(false)}
    >
      <div
        className="w-full max-w-xl overflow-hidden rounded-lg border border-slate-700 bg-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b border-slate-800 px-3">
          <Search className="h-4 w-4 text-slate-500" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            onKeyDown={onInputKey}
            placeholder="Search findings, investigations, or jump to a page…"
            className="flex-1 bg-transparent py-3 text-sm text-slate-100 placeholder:text-slate-600 focus:outline-none"
          />
          {loading && <Loader2 className="h-4 w-4 animate-spin text-slate-500" />}
          <kbd className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-500">ESC</kbd>
        </div>

        <div className="max-h-80 overflow-y-auto py-2">
          {items.length === 0 && (
            <p className="px-4 py-6 text-center text-sm text-slate-500">
              {query.trim() ? "No matches." : "Type to search, or pick a destination."}
            </p>
          )}

          {groups.map((group) => {
            const groupItems = items.filter((i) => i.group === group);
            if (groupItems.length === 0) return null;
            return (
              <div key={group} className="mb-1">
                <p className="px-4 py-1 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
                  {group}
                </p>
                {groupItems.map((item) => {
                  flatIndex += 1;
                  const isActive = flatIndex === active;
                  const idx = flatIndex;
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      onMouseEnter={() => setActive(idx)}
                      onClick={() => activate(item)}
                      className={`flex w-full items-center gap-3 px-4 py-2 text-left text-sm ${
                        isActive ? "bg-slate-800 text-slate-100" : "text-slate-300 hover:bg-slate-800/50"
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0 text-slate-500" />
                      <span className="min-w-0 flex-1 truncate">{item.label}</span>
                      {item.sublabel && (
                        <span className="shrink-0 truncate text-xs text-slate-500">{item.sublabel}</span>
                      )}
                      {isActive && <CornerDownLeft className="h-3.5 w-3.5 shrink-0 text-slate-500" />}
                    </button>
                  );
                })}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
