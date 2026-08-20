import { useEffect, useRef, useState } from "react";

import { api } from "../services/api";
import type { MonitoringFrame } from "../types";

// The single realtime primitive. Every surface that wants live monitoring frames
// goes through this hook, so there is one connection strategy — open, route
// frames, reconnect on drop, clean up on unmount — rather than each page hand-
// rolling a socket.
//
// The status reflects the socket's *actual* state, not an optimistic guess: it
// only becomes "live" on the WebSocket's `open` event, never merely because a
// socket object was constructed. That distinction is the whole point — a "LIVE"
// badge shown while the connection is still handshaking (or already dropped) is
// the fake indicator this exists to prevent.
export type RealtimeStatus = "offline" | "connecting" | "live" | "reconnecting";

const RECONNECT_DELAY_MS = 5000;

interface RealTimeUpdatesOptions {
  enabled?: boolean;
  deviceIds?: string[];
  minSeverity?: string;
  onFrame?: (frame: MonitoringFrame) => void;
  onConnectionChange?: (connected: boolean) => void;
  onStatusChange?: (status: RealtimeStatus) => void;
}

export function useRealTimeUpdates(options: RealTimeUpdatesOptions = {}) {
  const { enabled = true, deviceIds = [], minSeverity } = options;

  const [status, setStatus] = useState<RealtimeStatus>("offline");
  const [lastFrame, setLastFrame] = useState<MonitoringFrame | null>(null);

  const socketRef = useRef<WebSocket | null>(null);
  const reconnectRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Callbacks live in refs so a parent passing a fresh closure each render does
  // not tear down and reopen the socket. Only the connection inputs below do.
  const cbRef = useRef(options);
  cbRef.current = options;

  const setStatusAndNotify = (next: RealtimeStatus) => {
    setStatus(next);
    cbRef.current.onStatusChange?.(next);
    cbRef.current.onConnectionChange?.(next === "live");
  };

  useEffect(() => {
    if (!enabled) {
      setStatusAndNotify("offline");
      return;
    }

    let disposed = false;

    const clearReconnect = () => {
      if (reconnectRef.current) {
        clearTimeout(reconnectRef.current);
        reconnectRef.current = null;
      }
    };

    const open = (isRetry: boolean) => {
      if (disposed) return;
      setStatusAndNotify(isRetry ? "reconnecting" : "connecting");

      const socket = api.openMonitoringStream({
        deviceIds,
        minSeverity,
        onFrame: (frame) => {
          if (disposed) return;
          setLastFrame(frame);
          cbRef.current.onFrame?.(frame);
        },
        onClose: () => {
          socketRef.current = null;
          if (disposed || !enabled) {
            setStatusAndNotify("offline");
            return;
          }
          // The server caps socket lifetime, so a clean close is expected — the
          // reconnect re-snapshots via the normal queries the frames augment.
          setStatusAndNotify("reconnecting");
          clearReconnect();
          reconnectRef.current = setTimeout(() => open(true), RECONNECT_DELAY_MS);
        },
        onError: () => {
          // An error is always followed by a close event, which owns the
          // reconnect. Nothing to do here but avoid claiming "live".
        },
      });

      if (!socket) {
        // No access token — not a transient drop, so do not spin on reconnect.
        setStatusAndNotify("offline");
        return;
      }

      socketRef.current = socket;
      // The real signal: connected only once the handshake completes.
      socket.onopen = () => {
        if (!disposed) setStatusAndNotify("live");
      };
    };

    open(false);

    return () => {
      disposed = true;
      clearReconnect();
      if (socketRef.current) {
        socketRef.current.close();
        socketRef.current = null;
      }
      setStatus("offline");
    };
    // Reconnect only when the actual connection inputs change, not on every
    // parent render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, deviceIds.join(","), minSeverity]);

  return {
    status,
    isConnected: status === "live",
    lastFrame,
  };
}
