import { create } from "zustand";

import { api, setSessionEndedHandler, tokens } from "../services/api";
import type { AuthUser } from "../types";

interface AuthState {
  user: AuthUser | null;
  /** True until the initial session restore has settled. */
  initializing: boolean;
  error: string | null;
  signingIn: boolean;

  restore: () => Promise<void>;
  login: (email: string, password: string) => Promise<void>;
  changePassword: (current: string, next: string) => Promise<void>;
  /** Drop the signed-in user without calling the API — the tokens are already dead. */
  endSession: () => void;
  logout: () => Promise<void>;
  clearError: () => void;

  has: (permission: string) => boolean;
}

export const useAuth = create<AuthState>((set, get) => ({
  user: null,
  initializing: true,
  error: null,
  signingIn: false,

  /**
   * Restore a session from stored tokens on load.
   *
   * /auth/me is used deliberately: it is one of only two endpoints reachable
   * while a forced password change is pending, so it works for every valid
   * session rather than only fully-provisioned ones.
   */
  restore: async () => {
    if (!tokens.access()) {
      set({ initializing: false });
      return;
    }
    try {
      set({ user: await api.me(), initializing: false });
    } catch {
      tokens.clear();
      set({ user: null, initializing: false });
    }
  },

  login: async (email, password) => {
    set({ signingIn: true, error: null });
    try {
      const result = await api.login(email, password);
      tokens.set(result.access_token, result.refresh_token);
      set({ user: result.user, signingIn: false });
    } catch (err) {
      set({
        error: err instanceof Error ? err.message : "Sign-in failed.",
        signingIn: false,
      });
      throw err;
    }
  },

  changePassword: async (current, next) => {
    await api.changePassword(current, next);
    // Changing a password invalidates every token issued before it, including
    // the one this request used. The stored tokens are dropped immediately
    // because they are dead, but `user` is left in place so the calling screen
    // can render its confirmation — clearing both here unmounted that screen
    // before it was ever seen, dropping the user straight back to sign-in with
    // no indication the change had worked.
    tokens.clear();
    set({ error: null });
  },

  endSession: () => set({ user: null, error: null }),

  logout: async () => {
    await api.logout();
    set({ user: null, error: null });
  },

  clearError: () => set({ error: null }),

  has: (permission) => get().user?.permissions.includes(permission) ?? false,
}));

// The API client signals an unrecoverable session from outside React, so the
// store is updated here rather than at each call site.
setSessionEndedHandler(() => {
  useAuth.setState({ user: null, error: "Your session has ended. Please sign in again." });
});
