import { Loader2, Wifi, WifiOff } from "lucide-react";

import type { RealtimeStatus } from "../hooks";

// A single, honest realtime indicator. It shows exactly what the socket is
// doing — LIVE only once the handshake completed, RECONNECTING while a dropped
// connection is being re-established, OFFLINE otherwise. There is no state it
// can show that the connection is not actually in.
export function ConnectionStatus({ status }: { status: RealtimeStatus }) {
  if (status === "live") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-emerald-400">
        <span className="relative flex h-2 w-2">
          <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-500 opacity-75" />
          <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-500" />
        </span>
        Live
      </span>
    );
  }
  if (status === "connecting" || status === "reconnecting") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-amber-400">
        <Loader2 className="h-3 w-3 animate-spin" />
        {status === "connecting" ? "Connecting" : "Reconnecting"}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
      <WifiOff className="h-3 w-3" />
      Offline
    </span>
  );
}

// Exported for surfaces that want just the icon glyph elsewhere.
export const ConnectionIcon = Wifi;
