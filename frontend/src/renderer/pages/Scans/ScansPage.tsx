import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Loader2, Play, CheckCircle2, Clock, Shield, Network, Globe, Database, Zap, RefreshCw } from "lucide-react";
import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";

import { api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { ScanResult } from "../../types";

const AGENTS = [
  { 
    type: "security", 
    label: "Endpoint Security", 
    note: "Processes, persistence, Defender, ransomware detection",
    icon: Shield,
    color: "emerald"
  },
  { 
    type: "network", 
    label: "Network Security", 
    note: "Connections, listeners, DNS, beaconing analysis",
    icon: Network,
    color: "sky"
  },
  { 
    type: "quantum", 
    label: "Quantum Readiness", 
    note: "Certificates, SSH keys, TLS posture assessment",
    icon: Globe,
    color: "purple"
  },
  { 
    type: "github", 
    label: "Repository Security", 
    note: "Secrets, CI workflows, dependency scanning",
    icon: Database,
    color: "amber"
  },
];

const SCAN_STEPS = [
  { id: "initialize", label: "Initialize", duration: 2 },
  { id: "collect", label: "Collect Data", duration: 5 },
  { id: "analyze", label: "Analyze", duration: 8 },
  { id: "correlate", label: "Correlate", duration: 4 },
  { id: "report", label: "Generate Report", duration: 3 },
];

export default function ScansPage() {
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const canScan = useAuth((s) => s.has("scan:run"));
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState<string | null>(null);
  const [currentStep, setCurrentStep] = useState(0);
  const [progress, setProgress] = useState(0);

  const scans = useQuery({ 
    queryKey: ["scans"], 
    queryFn: () => api.listScans(),
    refetchInterval: running ? 5_000 : 30_000,
  });

  const run = useMutation({
    mutationFn: (agentType: string) => api.runScan(agentType, "quick"),
    onSuccess: (data) => {
      setResult(data);
      setRunning(null);
      setCurrentStep(0);
      setProgress(100);
      void queryClient.invalidateQueries({ queryKey: ["scans"] });
      void queryClient.invalidateQueries({ queryKey: ["approvals"] });
      void queryClient.invalidateQueries({ queryKey: ["findings"] });
    },
    onError: (err) => {
      setError(err instanceof Error ? err.message : "Scan failed.");
      setRunning(null);
      setCurrentStep(0);
      setProgress(0);
    },
  });

  // Simulate progress when running
  useEffect(() => {
    if (running) {
      setProgress(0);
      setCurrentStep(0);
      
      const interval = setInterval(() => {
        setProgress(prev => {
          if (prev >= 100) {
            clearInterval(interval);
            return 100;
          }
          const newProgress = prev + 2;
          
          // Update step based on progress
          setCurrentStep(Math.floor(newProgress / 20));
          
          return newProgress;
        });
      }, 200);
      
      return () => clearInterval(interval);
    }
  }, [running]);

  const resetScan = () => {
    setResult(null);
    setError(null);
    setProgress(0);
    setCurrentStep(0);
  };

  return (
    <div className="space-y-6">
      <header>
        <h1 className="text-xl font-semibold text-slate-100">Security Scans</h1>
        <p className="text-sm text-slate-400">
          Run security scans across different detection vectors. Scans detect and file decisions; they never change endpoints.
        </p>
      </header>

      {/* Scan Agent Selection */}
      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {AGENTS.map((agent) => {
          const Icon = agent.icon;
          const isRunning = running === agent.type;
          return (
            <div 
              key={agent.type} 
              className={`rounded-lg border bg-slate-900 p-4 transition-all ${
                isRunning ? 'border-sky-500 ring-1 ring-sky-500' : 'border-slate-800'
              }`}
            >
              <div className="flex items-center gap-3 mb-3">
                <div className={`p-2 rounded-lg bg-${agent.color}-950 border border-${agent.color}-800`}>
                  <Icon className={`h-5 w-5 text-${agent.color}-400`} />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">{agent.label}</h3>
                  <p className="text-xs text-slate-500">{agent.note}</p>
                </div>
              </div>
              
              <button
                onClick={() => { 
                  resetScan(); 
                  setRunning(agent.type); 
                  setProgress(0);
                  setCurrentStep(0);
                  run.mutate(agent.type); 
                }}
                disabled={!canScan || running !== null}
                title={canScan ? undefined : "Your role does not grant scan:run"}
                className={`w-full mt-2 inline-flex items-center justify-center gap-2 rounded px-3 py-2 text-sm font-medium transition-colors ${
                  isRunning 
                    ? 'bg-sky-600 text-white cursor-default' 
                    : 'bg-slate-800 text-slate-200 hover:bg-slate-700 disabled:opacity-40 disabled:cursor-not-allowed'
                }`}
              >
                {isRunning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" /> 
                    Scanning…
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4" /> 
                    Run Scan
                  </>
                )}
              </button>
            </div>
          );
        })}
      </section>

      {/* Progress Section */}
      {running && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-100">Scan Progress</h2>
            <span className="text-xs text-slate-500">{progress}% complete</span>
          </div>
          
          {/* Progress Bar */}
          <div className="w-full bg-slate-800 rounded-full h-2 mb-6">
            <div 
              className="bg-sky-500 h-2 rounded-full transition-all duration-300" 
              style={{ width: `${progress}%` }}
            />
          </div>

          {/* Step Indicators */}
          <div className="flex items-center justify-between">
            {SCAN_STEPS.map((step, index) => (
              <div key={step.id} className="flex flex-col items-center gap-2 flex-1">
                <div className={`w-8 h-8 rounded-full flex items-center justify-center text-xs font-medium ${
                  index <= currentStep 
                    ? 'bg-sky-500 text-white' 
                    : 'bg-slate-800 text-slate-500'
                }`}>
                  {index < currentStep ? (
                    <CheckCircle2 className="h-4 w-4" />
                  ) : (
                    index + 1
                  )}
                </div>
                <span className={`text-xs ${
                  index <= currentStep ? 'text-slate-200' : 'text-slate-600'
                }`}>
                  {step.label}
                </span>
              </div>
            ))}
          </div>

          <p className="mt-4 text-xs text-slate-500 text-center">
            A quick scan inspects the live host and typically takes 1-2 minutes. Results will appear when complete.
          </p>
        </section>
      )}

      {error && (
        <div role="alert" className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
          <AlertTriangle className="h-4 w-4" /> {error}
        </div>
      )}

      {/* Results Section */}
      {result && (
        <section className="rounded-lg border border-slate-800 bg-slate-900 p-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-100">Scan Results</h2>
            <button
              onClick={resetScan}
              className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200"
            >
              <RefreshCw className="h-3 w-3" /> Clear
            </button>
          </div>
          
          <dl className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
            <ResultStat label="Findings" value={result.findings_ingested} icon={Zap} color="sky" />
            <ResultStat label="Deduplicated" value={result.findings_deduplicated} icon={CheckCircle2} color="emerald" />
            <ResultStat label="Below Risk Floor" value={result.findings_below_risk_floor} icon={Shield} color="amber" />
            <ResultStat label="Approvals" value={result.approvals_created} icon={Clock} color="purple" />
            <ResultStat label="Workflows" value={result.workflows_created} icon={Network} color="blue" />
            <ResultStat label="Failed" value={result.workflows_failed} icon={AlertTriangle} color="red" emphasis={result.workflows_failed > 0} />
          </dl>
          
          {result.degraded_reasons.length > 0 && (
            <div className="mt-4 p-3 rounded border border-amber-900 bg-amber-950/50">
              <p className="text-xs text-amber-300">
                <strong className="text-amber-200">Ran degraded:</strong> {result.degraded_reasons.join("; ")}. 
                Findings still carry deterministic explanations and rollback plans.
              </p>
            </div>
          )}

          {result.llm_used && (
            <div className="mt-4 p-3 rounded border border-sky-900 bg-sky-950/50">
              <p className="text-xs text-sky-300">
                <strong className="text-sky-200">AI Analysis:</strong> This scan used LLM-assisted analysis for enhanced detection.
              </p>
            </div>
          )}
        </section>
      )}

      {/* Recent Scans Table */}
      <section>
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-slate-200">Recent Scans</h2>
          {scans.data?.scans.length === 0 && !scans.isLoading && (
            <span className="text-xs text-slate-500">No scans yet</span>
          )}
        </div>
        
        {scans.isLoading && (
          <div className="flex items-center justify-center py-8 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin mr-2" /> Loading…
          </div>
        )}
        
        <div className="overflow-x-auto rounded-lg border border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th scope="col" className="px-4 py-3">Agent</th>
                <th scope="col" className="px-4 py-3">Type</th>
                <th scope="col" className="px-4 py-3">Status</th>
                <th scope="col" className="px-4 py-3">Findings</th>
                <th scope="col" className="px-4 py-3">Critical</th>
                <th scope="col" className="px-4 py-3">Duration</th>
                <th scope="col" className="px-4 py-3">Started</th>
                <th scope="col" className="px-4 py-3">Action</th>
              </tr>
            </thead>
            <tbody>
              {scans.data?.scans.map((s) => (
                <tr key={s.id} className="border-b border-slate-900 last:border-0 hover:bg-slate-900/50">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      {getAgentIcon(s.agent_type)}
                      <span className="text-slate-200">{s.agent_type}</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-slate-400 capitalize">{s.scan_type}</td>
                  <td className="px-4 py-3">
                    <StatusBadge status={s.status} />
                  </td>
                  <td className="px-4 py-3 tabular-nums text-slate-300">{s.findings_count}</td>
                  <td className="px-4 py-3 tabular-nums">
                    <span className={s.critical_count > 0 ? 'text-red-400 font-medium' : 'text-slate-400'}>
                      {s.critical_count}
                    </span>
                  </td>
                  <td className="px-4 py-3 tabular-nums text-slate-400">
                    {s.duration_seconds != null ? `${s.duration_seconds}s` : "—"}
                  </td>
                  <td className="px-4 py-3 text-slate-500">
                    {s.started_at ? new Date(s.started_at).toLocaleString() : "—"}
                  </td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => navigate(`/scans/${s.id}`)}
                      className="text-xs text-sky-400 hover:text-sky-300"
                    >
                      View Details
                    </button>
                  </td>
                </tr>
              ))}
              {scans.data?.scans.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                    <RefreshCw className="h-8 w-8 mx-auto mb-2 text-slate-600" />
                    No scans yet. Run a scan to get started.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function ResultStat({ label, value, icon: Icon, color, emphasis = false }: { 
  label: string; 
  value: number; 
  icon: any; 
  color: string;
  emphasis?: boolean;
}) {
  return (
    <div className={`rounded border p-3 ${emphasis ? `border-red-800 bg-red-950` : `border-slate-800 bg-slate-950`}`}>
      <Icon className={`h-4 w-4 text-${color}-400 mb-1`} />
      <dt className="text-xs uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className={`mt-1 text-lg font-semibold tabular-nums ${emphasis ? 'text-red-300' : 'text-slate-100'}`}>{value}</dd>
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, string> = {
    completed: "bg-emerald-950 text-emerald-300 border-emerald-800",
    running: "bg-sky-950 text-sky-300 border-sky-800",
    failed: "bg-red-950 text-red-300 border-red-800",
    pending: "bg-amber-950 text-amber-300 border-amber-800",
  };
  
  const defaultStyle = "bg-slate-950 text-slate-300 border-slate-800";
  
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs ${styles[status] || defaultStyle}`}>
      {status === 'running' && <Loader2 className="h-3 w-3 animate-spin" />}
      {status}
    </span>
  );
}

function getAgentIcon(agentType: string) {
  const icons: Record<string, any> = {
    security: Shield,
    network: Network,
    quantum: Globe,
    github: Database,
  };
  const Icon = icons[agentType] || Shield;
  return <Icon className="h-4 w-4 text-slate-500" />;
}
