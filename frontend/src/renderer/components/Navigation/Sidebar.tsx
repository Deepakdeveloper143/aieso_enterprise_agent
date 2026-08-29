import {
  Atom,
  Bell,
  Bot,
  Bug,
  Cloud,
  Workflow,
  ClipboardCheck,
  ClipboardList,
  Crosshair,
  FileArchive,
  Flame,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Boxes,
  Monitor,
  Network,
  Radar,
  ShieldCheck,
  Siren,
  Sparkles,
  Activity,
  Settings,
  Share2,
  GitBranch,
} from "lucide-react";
import { NavLink } from "react-router-dom";

import { useAuth } from "../../store/auth";

// Each link declares the permission it needs, so the navigation shows only
// what this role can actually open. Hiding a link is presentation, not
// security — the API enforces the same rules independently.
const LINKS = [
  { to: "/command", label: "Command Center", icon: Boxes, permission: "finding:read" },
  { to: "/overview", label: "Overview", icon: LayoutDashboard, permission: "report:read" },
  { to: "/soc", label: "SOC", icon: Activity, permission: "finding:read" },
  { to: "/approvals", label: "Approvals", icon: ClipboardCheck, permission: "approval:read" },
  // Investigations sit next to Findings because that is the relationship:
  // an investigation is what produces them.
  { to: "/investigations", label: "Investigations", icon: Workflow, permission: "scan:read" },
  { to: "/findings", label: "Findings", icon: Siren, permission: "finding:read" },
  { to: "/incidents", label: "Incidents", icon: Flame, permission: "finding:read" },
  { to: "/vulnerabilities", label: "Vulnerabilities", icon: Bug, permission: "finding:read" },
  { to: "/threat-intel", label: "Threat Intel", icon: Crosshair, permission: "finding:read" },
  { to: "/cloud", label: "Cloud Security", icon: Cloud, permission: "agent:read" },
  { to: "/iam", label: "Identity Security", icon: KeyRound, permission: "finding:read" },
  { to: "/network", label: "Network Security", icon: Network, permission: "finding:read" },
  { to: "/compliance", label: "Compliance", icon: ClipboardList, permission: "finding:read" },
  { to: "/quantum", label: "Quantum Security", icon: Atom, permission: "finding:read" },
  { to: "/security-graph", label: "Security Graph", icon: GitBranch, permission: "finding:read" },
  { to: "/scans", label: "Scans", icon: Radar, permission: "scan:read" },
  { to: "/repositories", label: "Repo Scanner", icon: FileArchive, permission: "scan:run" },
  { to: "/agents", label: "Agents", icon: Bot, permission: "agent:read" },
  // The A2A fabric is a read view over the same agent registry, so it shares
  // the agent:read gate — the API enforces it independently regardless.
  { to: "/a2a", label: "A2A Fabric", icon: Network, permission: "agent:read" },
  // The Copilot reads security data and explains it; the backend gates it on
  // finding:read and can never remediate through it.
  { to: "/copilot", label: "Copilot", icon: Sparkles, permission: "finding:read" },
  { to: "/endpoints", label: "Endpoints", icon: Monitor, permission: "management:read" },
  // Alerts sit with the operational links: anyone working the queue needs
  // to see what was raised. The two below are administrative.
  { to: "/alerts", label: "Alerts", icon: Bell, permission: "finding:read" },
  { to: "/vault", label: "Vault", icon: KeyRound, permission: "secret:manage" },
  // Secure Share is available to every authenticated user (share a file you own,
  // or receive one addressed to you); agent:read is held by all roles.
  { to: "/secure-share", label: "Secure Share", icon: Share2, permission: "agent:read" },
  // Settings is reachable by every role — General, Appearance, and Diagnostics
  // are open to all, and each panel enforces its own access server-side.
  // agent:read is held by every role, so this gates the link "in" for everyone.
  { to: "/settings", label: "Settings", icon: Settings, permission: "agent:read" },
] as const;

export default function Sidebar() {
  const { user, logout, has } = useAuth();
  const visible = LINKS.filter((link) => has(link.permission));

  return (
    <nav className="flex w-56 shrink-0 flex-col border-r border-slate-800 bg-slate-900">
      <div className="flex items-center gap-2 border-b border-slate-800 px-4 py-4">
        <ShieldCheck className="h-5 w-5 text-sky-400" aria-hidden="true" />
        <span className="font-semibold text-slate-100">AI-ESO</span>
      </div>

      <ul className="flex-1 space-y-1 p-2">
        {visible.map(({ to, label, icon: Icon }) => (
          <li key={to}>
            <NavLink
              to={to}
              className={({ isActive }) =>
                `flex items-center gap-2 rounded px-3 py-2 text-sm ${
                  isActive
                    ? "bg-slate-800 text-slate-100"
                    : "text-slate-400 hover:bg-slate-800 hover:text-slate-200"
                }`
              }
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {label}
            </NavLink>
          </li>
        ))}
      </ul>

      <div className="border-t border-slate-800 p-3">
        <p className="truncate text-sm text-slate-200" title={user?.email}>
          {user?.full_name || user?.email}
        </p>
        <p className="mb-2 text-xs uppercase tracking-wide text-slate-500">{user?.role}</p>
        <button
          onClick={() => void logout()}
          className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-sm text-slate-400 hover:bg-slate-800 hover:text-slate-200"
        >
          <LogOut className="h-4 w-4" aria-hidden="true" />
          Sign out
        </button>
      </div>
    </nav>
  );
}
