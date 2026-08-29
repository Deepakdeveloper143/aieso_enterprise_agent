import { useEffect } from "react";
import { Navigate, Route, Routes } from "react-router-dom";

import CommandPalette from "./components/CommandPalette";
import WallpaperLayer from "./components/WallpaperLayer";
import Sidebar from "./components/Navigation/Sidebar";
import A2AFabricPage from "./pages/A2A/A2AFabricPage";
import AgentCommandCenterPage from "./pages/Agents/AgentCommandCenterPage";
import CloudSecurityPage from "./pages/Cloud/CloudSecurityPage";
import ComplianceCenterPage from "./pages/Compliance/ComplianceCenterPage";
import EcosystemPage from "./pages/Command/EcosystemPage";
import SecurityCopilotPage from "./pages/Copilot/SecurityCopilotPage";
import IamSecurityPage from "./pages/Iam/IamSecurityPage";
import IncidentsPage from "./pages/Incidents/IncidentsPage";
import NetworkSecurityPage from "./pages/Network/NetworkSecurityPage";
import QuantumSecurityPage from "./pages/Quantum/QuantumSecurityPage";
import RepositoryScannerPage from "./pages/Repositories/RepositoryScannerPage";
import ThreatIntelPage from "./pages/ThreatIntel/ThreatIntelPage";
import VulnerabilitiesPage from "./pages/Vulnerabilities/VulnerabilitiesPage";
import ApprovalsPage from "./pages/Approvals/ApprovalsPage";
import ChangePasswordPage from "./pages/Auth/ChangePasswordPage";
import LoginPage from "./pages/Auth/LoginPage";
import ExecutiveDashboardPage from "./pages/Dashboard/ExecutiveDashboard";
import EndpointsPage from "./pages/Endpoints/EndpointsPage";
import FindingsPage from "./pages/Findings/FindingsPage";
import InvestigationsPage from "./pages/Investigations/InvestigationsPage";
import NotificationsPage from "./pages/Notifications/NotificationsPage";
import ScansPage from "./pages/Scans/ScansPage";
import SecurityGraphPage from "./pages/SecurityGraph/SecurityGraphPage";
import ScanDetailsPage from "./pages/Scans/ScanDetailsPage";
import SecureSharePage from "./pages/SecureShare/SecureSharePage";
import SettingsPage from "./pages/Settings/SettingsPage";
import SOCDashboardPage from "./pages/SOC/SOCDashboard";
import VaultPage from "./pages/Vault/VaultPage";
import { useAuth } from "./store/auth";
import { initAppearance } from "./store/appearance";

export default function App() {
  const { user, initializing, restore, has } = useAuth();

  useEffect(() => {
    void restore();
  }, [restore]);

  // Apply persisted appearance preferences (theme, accent, motion) to the
  // document root before the shell renders anything the user will read.
  useEffect(() => {
    initAppearance();
  }, []);

  if (initializing) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-500">
        Restoring session…
      </div>
    );
  }

  if (!user) return <LoginPage />;

  // A provisioned account can reach exactly two endpoints until its temporary
  // password is replaced. Showing the full shell would render a UI where every
  // panel returns 403, so the change is the only thing on screen.
  if (user.must_change_password) return <ChangePasswordPage />;

  // An executive cannot run scans or decide approvals, so the queue is the
  // wrong first screen for them; everyone else works the queue.
  const landingRoute = has("approval:decide") ? "/soc" : "/overview";

  return (
    <>
      <WallpaperLayer />
      <div className="relative z-10 flex h-screen text-slate-200">
      <CommandPalette />
      <Sidebar />
      <main className="min-w-0 flex-1 overflow-y-auto p-6">
        <Routes>
          {/* Land where the role can actually act: an executive gets posture,
              everyone else gets the queue they are expected to work. */}
          <Route path="/" element={<Navigate to={landingRoute} replace />} />
          <Route path="/command" element={<EcosystemPage />} />
          <Route path="/overview" element={<ExecutiveDashboardPage />} />
          <Route path="/soc" element={<SOCDashboardPage />} />
          <Route path="/approvals" element={<ApprovalsPage />} />
          <Route path="/approvals/:id" element={<ApprovalsPage />} />
          <Route path="/findings" element={<FindingsPage />} />
          <Route path="/findings/:id" element={<FindingsPage />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/threat-intel" element={<ThreatIntelPage />} />
          <Route path="/cloud" element={<CloudSecurityPage />} />
          <Route path="/iam" element={<IamSecurityPage />} />
          <Route path="/network" element={<NetworkSecurityPage />} />
          <Route path="/compliance" element={<ComplianceCenterPage />} />
          <Route path="/quantum" element={<QuantumSecurityPage />} />
          <Route path="/scans" element={<ScansPage />} />
          <Route path="/security-graph" element={<SecurityGraphPage />} />
          <Route path="/scans/:scanId" element={<ScanDetailsPage />} />
          <Route path="/repositories" element={<RepositoryScannerPage />} />
          <Route path="/agents" element={<AgentCommandCenterPage />} />
          <Route path="/a2a" element={<A2AFabricPage />} />
          <Route path="/copilot" element={<SecurityCopilotPage />} />
          <Route path="/endpoints" element={<EndpointsPage />} />
          <Route path="/endpoints/:id" element={<EndpointsPage />} />

          {/* The alert feed is reachable by anyone who works the queue; the
              other two are administrative. Routes are declared for every role
              regardless — the API enforces access independently, and a route
              that 403s is a clearer answer than one that silently redirects. */}
          <Route path="/investigations" element={<InvestigationsPage />} />
          <Route path="/investigations/:id" element={<InvestigationsPage />} />
          <Route path="/alerts" element={<NotificationsPage />} />
          <Route path="/vault" element={<VaultPage />} />
          <Route path="/secure-share" element={<SecureSharePage />} />
          <Route path="/secure-share/receive" element={<SecureSharePage />} />
          <Route path="/settings" element={<SettingsPage />} />

          <Route path="*" element={<Navigate to={landingRoute} replace />} />
        </Routes>
      </main>
      </div>
    </>
  );
}
