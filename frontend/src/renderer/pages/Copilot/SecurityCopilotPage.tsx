import { useRef, useState, useEffect } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import {
  AlertTriangle,
  Bot,
  ClipboardCheck,
  CornerDownLeft,
  Loader2,
  Radar,
  ShieldCheck,
  Siren,
  Sparkles,
  User as UserIcon,
} from "lucide-react";

import { api } from "../../services/api";
import { useAuth } from "../../store/auth";
import type { AssistantCitation, AssistantReply } from "../../types";

// Maps a citation to a real in-app route, or null when the entity has no
// addressable page. Only id-backed types the router actually serves become
// links; anything else (posture summaries, unmapped types) stays plain text —
// no invented URLs.
function citationRoute(c: AssistantCitation): string | null {
  switch (c.source_type) {
    case "finding":
      return c.source_id ? `/findings/${c.source_id}` : null;
    case "investigation":
      return c.source_id ? `/investigations/${c.source_id}` : null;
    case "approval":
      return c.source_id ? `/approvals/${c.source_id}` : null;
    case "scan":
      return "/scans";
    default:
      return null;
  }
}

// A turn as shown in the transcript. User turns are local; assistant turns are
// exactly what the backend returned — including its provenance, so the UI never
// implies a model was involved when the reply was a deterministic lookup.
interface Turn {
  role: "user" | "assistant";
  content: string;
  reply?: AssistantReply;
}

export default function SecurityCopilotPage() {
  const navigate = useNavigate();
  const { has } = useAuth();
  const [turns, setTurns] = useState<Turn[]>([]);
  const [input, setInput] = useState("");
  const [sessionId, setSessionId] = useState<string | undefined>(undefined);
  // Per-turn feedback for a failed "Investigate" (e.g. the backend's 422 when a
  // query asks for an action). Keyed by the assistant turn index.
  const [investigateError, setInvestigateError] = useState<{ index: number; message: string } | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const capabilities = useQuery({
    queryKey: ["assistant-capabilities"],
    queryFn: () => api.assistantCapabilities(),
  });

  const chat = useMutation({
    mutationFn: (message: string) => api.assistantChat(message, sessionId),
    onSuccess: (reply) => {
      setSessionId(reply.session_id);
      setTurns((prev) => [...prev, { role: "assistant", content: reply.content, reply }]);
    },
  });

  // Starts a real investigation from the question that produced a turn. On
  // success it hands off to the investigation workspace; on failure (commonly
  // the read-only 422) it surfaces the backend's reason next to that turn.
  const investigate = useMutation({
    mutationFn: (vars: { index: number; query: string }) =>
      api.assistantInvestigate(vars.query, sessionId),
    onSuccess: (investigation) => {
      setInvestigateError(null);
      // Deep-link straight to the investigation it just created.
      navigate(`/investigations/${investigation.id}`);
    },
    onError: (err: Error, vars) => {
      setInvestigateError({ index: vars.index, message: err.message });
    },
  });

  const canInvestigate = has("scan:run");
  const canApprove = has("approval:read");

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [turns, chat.isPending]);

  const send = (message: string) => {
    const trimmed = message.trim();
    if (!trimmed || chat.isPending) return;
    setTurns((prev) => [...prev, { role: "user", content: trimmed }]);
    setInput("");
    chat.mutate(trimmed);
  };

  return (
    <div className="flex h-[calc(100vh-3rem)] flex-col">
      <header className="mb-4">
        <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100">
          <Sparkles className="h-5 w-5 text-sky-400" /> Security Copilot
        </h1>
        <p className="text-sm text-slate-400">
          Asks the backend Security Assistant, which reads your security data and explains it. It
          cannot change anything — remediation only runs after a human approves it.
        </p>
      </header>

      {capabilities.data && (
        <div className="mb-3 flex items-center gap-2 text-xs text-slate-500">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          Role <span className="text-slate-300">{capabilities.data.role}</span> · read-only ·
          {capabilities.data.tools.length} tools available
        </div>
      )}

      <div
        ref={scrollRef}
        className="flex-1 space-y-4 overflow-y-auto rounded-lg border border-slate-800 bg-slate-900 p-4"
      >
        {turns.length === 0 && (
          <div className="flex h-full flex-col items-center justify-center text-center">
            <Bot className="mb-3 h-10 w-10 text-slate-700" />
            <p className="text-sm text-slate-400">Ask about your security posture.</p>
            {capabilities.data && capabilities.data.suggested_questions.length > 0 && (
              <div className="mt-4 flex max-w-lg flex-wrap justify-center gap-2">
                {capabilities.data.suggested_questions.map((q) => (
                  <button
                    key={q}
                    onClick={() => send(q)}
                    className="rounded-full border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-300 hover:border-sky-700 hover:text-sky-300"
                  >
                    {q}
                  </button>
                ))}
              </div>
            )}
            {capabilities.isError && (
              <p className="mt-3 flex items-center gap-2 text-xs text-red-400">
                <AlertTriangle className="h-3.5 w-3.5" />
                {(capabilities.error as Error).message}
              </p>
            )}
          </div>
        )}

        {turns.map((turn, index) => (
          <div key={index} className="space-y-2">
            <TurnBubble turn={turn} onNavigate={navigate} />
            {turn.role === "assistant" && !turn.reply?.blocked && (
              <div className="ml-10 flex flex-wrap items-center gap-2">
                {canInvestigate && (
                  <ActionButton
                    icon={Radar}
                    label="Investigate this"
                    pending={investigate.isPending && investigate.variables?.index === index}
                    onClick={() => {
                      // The question that produced this reply is the preceding
                      // user turn; that is what the investigation is built from.
                      const query = turns[index - 1]?.content ?? turn.content;
                      setInvestigateError(null);
                      investigate.mutate({ index, query });
                    }}
                  />
                )}
                <ActionButton icon={Siren} label="View findings" onClick={() => navigate("/findings")} />
                {canApprove && (
                  <ActionButton
                    icon={ClipboardCheck}
                    label="Approval queue"
                    onClick={() => navigate("/approvals")}
                  />
                )}
                {investigateError?.index === index && (
                  <span className="inline-flex items-center gap-1 text-xs text-amber-400">
                    <AlertTriangle className="h-3 w-3" /> {investigateError.message}
                  </span>
                )}
              </div>
            )}
          </div>
        ))}

        {chat.isPending && (
          <div className="flex items-center gap-2 text-sm text-slate-500">
            <Loader2 className="h-4 w-4 animate-spin" /> Consulting security data…
          </div>
        )}
        {chat.isError && (
          <p className="flex items-center gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300">
            <AlertTriangle className="h-4 w-4" /> {(chat.error as Error).message}
          </p>
        )}
      </div>

      <form
        className="mt-3 flex items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          send(input);
        }}
      >
        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              send(input);
            }
          }}
          rows={1}
          placeholder="Ask the Security Copilot… (Enter to send, Shift+Enter for newline)"
          className="max-h-32 flex-1 resize-none rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-600 focus:outline-none"
        />
        <button
          type="submit"
          disabled={chat.isPending || !input.trim()}
          className="flex items-center gap-1.5 rounded bg-sky-600 px-3 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:bg-slate-700"
        >
          <CornerDownLeft className="h-4 w-4" /> Send
        </button>
      </form>
    </div>
  );
}

function ActionButton({
  icon: Icon,
  label,
  onClick,
  pending = false,
}: {
  icon: typeof Radar;
  label: string;
  onClick: () => void;
  pending?: boolean;
}) {
  return (
    <button
      onClick={onClick}
      disabled={pending}
      className="inline-flex items-center gap-1.5 rounded border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-300 hover:border-sky-700 hover:text-sky-300 disabled:cursor-not-allowed disabled:opacity-60"
    >
      {pending ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Icon className="h-3.5 w-3.5" />}
      {label}
    </button>
  );
}

function TurnBubble({ turn, onNavigate }: { turn: Turn; onNavigate: (route: string) => void }) {
  const isUser = turn.role === "user";
  return (
    <div className={`flex gap-3 ${isUser ? "flex-row-reverse" : ""}`}>
      <div
        className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full ${
          isUser ? "bg-slate-700" : "bg-sky-950 text-sky-300"
        }`}
      >
        {isUser ? <UserIcon className="h-4 w-4" /> : <Bot className="h-4 w-4" />}
      </div>
      <div className={`max-w-[75%] space-y-2 ${isUser ? "text-right" : ""}`}>
        <div
          className={`inline-block whitespace-pre-wrap rounded-lg px-3 py-2 text-sm ${
            isUser ? "bg-slate-800 text-slate-100" : "bg-slate-950 text-slate-200"
          }`}
        >
          {turn.content}
        </div>

        {turn.reply && (
          <div className="space-y-2 text-left">
            {turn.reply.blocked && (
              <p className="inline-flex items-center gap-1 rounded border border-amber-800 bg-amber-950 px-2 py-1 text-xs text-amber-300">
                <ShieldCheck className="h-3 w-3" /> This request was blocked by the input guard.
              </p>
            )}

            {/* Provenance: honest about whether a model was involved. */}
            <div className="flex flex-wrap gap-1 text-[11px]">
              <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-400">
                {turn.reply.llm_used ? "LLM-composed" : "deterministic lookup"}
              </span>
              {turn.reply.degraded_reason && (
                <span className="rounded bg-amber-950 px-1.5 py-0.5 text-amber-300">
                  degraded: {turn.reply.degraded_reason}
                </span>
              )}
            </div>

            {turn.reply.tools_used.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {turn.reply.tools_used.map((t, i) => (
                  <span
                    key={i}
                    className={`rounded px-1.5 py-0.5 text-[11px] ${
                      t.succeeded ? "bg-slate-800 text-slate-400" : "bg-red-950 text-red-300"
                    }`}
                    title={`${t.result_count} results`}
                  >
                    {t.tool} · {t.result_count}
                  </span>
                ))}
              </div>
            )}

            {turn.reply.citations.length > 0 && (
              <div className="space-y-1">
                <p className="text-[11px] font-semibold text-slate-500">Citations</p>
                {turn.reply.citations.map((c, i) => {
                  const route = citationRoute(c);
                  const body = (
                    <>
                      <span className="rounded bg-slate-800 px-1 py-0.5 text-slate-500">
                        {c.source_type}
                      </span>{" "}
                      {c.label}
                    </>
                  );
                  return route ? (
                    <button
                      key={i}
                      onClick={() => onNavigate(route)}
                      className="block text-left text-[11px] text-sky-400 hover:text-sky-300 hover:underline"
                    >
                      {body}
                    </button>
                  ) : (
                    <div key={i} className="text-[11px] text-slate-400">
                      {body}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
