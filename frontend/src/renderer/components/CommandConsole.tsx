import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation } from "@tanstack/react-query";
import { AlertTriangle, Loader2, Radar, Send, Sparkles } from "lucide-react";

import { ApiError, api } from "../services/api";
import { SecurityOperationPanel } from "./SecurityOperationPanel";
import { useAuth } from "../store/auth";
import type { AssistantReply } from "../types";

// The Command Center's natural-language console. It routes to the two real
// backend endpoints and nothing else:
//   * "Ask" → /security-assistant/chat (knowledge/explanation, Groq-backed).
//   * "Run as security task" → /security-assistant/investigate, which parses
//     the request into a declared playbook and dispatches the Supervisor.
//
// It deliberately does NOT decide anything itself: the backend chooses the
// playbook, refuses action phrasing ("fix it") with a 422, and gates every
// system-changing step behind the approval workflow. The console cannot bypass
// that — it only submits text and shows what the backend returned.

// Suggestions that map to genuinely supported backend behavior.
const KNOWLEDGE = ["What is a reverse shell?", "What does CVSS mean?", "What does ML-KEM-768 do?"];
const OPERATIONS = ["Scan my laptop", "Check my network security", "Assess my cryptographic posture"];

export function CommandConsole() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const canOperate = has("scan:run");
  const [input, setInput] = useState("");
  const [reply, setReply] = useState<AssistantReply | null>(null);
  const [sessionId, setSessionId] = useState<string | undefined>();
  // The live operation runs inline on the Command Center rather than navigating
  // away, so the whole lifecycle is visible on one page.
  const [operationId, setOperationId] = useState<string | null>(null);

  const ask = useMutation({
    mutationFn: (msg: string) => api.assistantChat(msg, sessionId),
    onSuccess: (r) => {
      setSessionId(r.session_id);
      setReply(r);
    },
  });

  const investigate = useMutation({
    mutationFn: (msg: string) => api.assistantInvestigate(msg, sessionId),
    onSuccess: (inv) => {
      setReply(null);
      setOperationId(inv.id);
    },
  });

  const busy = ask.isPending || investigate.isPending;

  return (
    <section className="rounded-lg border border-slate-800 bg-slate-900 p-4">
      <h2 className="mb-1 flex items-center gap-2 text-sm font-semibold text-slate-100">
        <Sparkles className="h-4 w-4 text-sky-400" /> Security Command
      </h2>
      <p className="mb-3 text-xs text-slate-500">
        Ask a security question, or run a real investigation. System-changing actions always require
        human approval — this console cannot bypass it.
      </p>

      <div className="flex items-end gap-2">
        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey && input.trim() && !busy) {
              e.preventDefault();
              ask.mutate(input.trim());
            }
          }}
          rows={1}
          placeholder="e.g. Scan my laptop  —  or  —  What is a reverse shell?"
          className="max-h-28 flex-1 resize-none rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-600 focus:outline-none"
        />
        <button
          onClick={() => input.trim() && ask.mutate(input.trim())}
          disabled={busy || !input.trim()}
          className="inline-flex items-center gap-1.5 rounded bg-sky-600 px-3 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:bg-slate-700"
        >
          {ask.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />} Ask
        </button>
        {canOperate && (
          <button
            onClick={() => input.trim() && investigate.mutate(input.trim())}
            disabled={busy || !input.trim()}
            title="Runs a real, read-only multi-agent investigation"
            className="inline-flex items-center gap-1.5 rounded border border-slate-700 px-3 py-2 text-sm text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {investigate.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Radar className="h-4 w-4" />} Run task
          </button>
        )}
      </div>

      {/* Suggestions */}
      <div className="mt-3 flex flex-wrap gap-1.5">
        {[...KNOWLEDGE, ...(canOperate ? OPERATIONS : [])].map((s) => (
          <button
            key={s}
            onClick={() => setInput(s)}
            disabled={busy}
            className="rounded-full border border-slate-700 bg-slate-950 px-2.5 py-1 text-[11px] text-slate-400 hover:border-sky-700 hover:text-sky-300 disabled:opacity-50"
          >
            {s}
          </button>
        ))}
      </div>

      {(ask.isError || investigate.isError) && (
        <p className="mt-3 flex items-center gap-2 rounded border border-amber-900 bg-amber-950 p-2 text-xs text-amber-300">
          <AlertTriangle className="h-3.5 w-3.5" />
          {((ask.error || investigate.error) as ApiError).message}
        </p>
      )}

      {reply && (
        <div className="mt-3 rounded border border-slate-800 bg-slate-950 p-3">
          <p className="whitespace-pre-wrap text-sm text-slate-200">{reply.content}</p>
          <div className="mt-2 flex flex-wrap gap-1 text-[11px]">
            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-400">
              {reply.llm_used ? "LLM-composed" : "deterministic lookup"}
            </span>
            {reply.degraded_reason && (
              <span className="rounded bg-amber-950 px-1.5 py-0.5 text-amber-300">
                {reply.degraded_reason}
              </span>
            )}
          </div>
          {reply.citations.map((c, i) => (
            <button
              key={i}
              onClick={() => c.source_type === "finding" && c.source_id && navigate(`/findings/${c.source_id}`)}
              className={`mt-1 block text-left text-[11px] ${
                c.source_type === "finding" && c.source_id
                  ? "text-sky-400 hover:text-sky-300"
                  : "text-slate-500"
              }`}
            >
              <span className="rounded bg-slate-800 px-1 py-0.5">{c.source_type}</span> {c.label}
            </button>
          ))}
          <p className="mt-2 text-[11px] text-slate-600">
            Full conversation and the Investigate action are on the{" "}
            <button onClick={() => navigate("/copilot")} className="text-sky-500 hover:underline">
              Security Copilot
            </button>
            .
          </p>
        </div>
      )}

      {operationId && (
        <div className="mt-4">
          <SecurityOperationPanel investigationId={operationId} onClose={() => setOperationId(null)} />
        </div>
      )}
    </section>
  );
}
