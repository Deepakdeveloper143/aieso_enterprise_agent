import { KeyRound } from "lucide-react";
import { useState } from "react";

import { useAuth } from "../../store/auth";

const MIN_LENGTH = 12;

export default function ChangePasswordPage() {
  const { user, changePassword, endSession, logout } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [done, setDone] = useState(false);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);

    if (next !== confirm) {
      setError("The new passwords do not match.");
      return;
    }
    if (next.length < MIN_LENGTH) {
      setError(`The new password must be at least ${MIN_LENGTH} characters.`);
      return;
    }

    setSubmitting(true);
    try {
      await changePassword(current, next);
      setDone(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not change the password.");
      setSubmitting(false);
    }
  };

  if (done) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 p-6">
        <div className="w-full max-w-sm rounded-lg border border-slate-800 bg-slate-900 p-6 text-center">
          <h1 className="text-lg font-semibold text-slate-100">Password changed</h1>
          <p className="mt-2 text-sm text-slate-400">
            Every existing session was signed out, including this one. Sign in again with
            your new password.
          </p>
          <button
            onClick={endSession}
            className="mt-4 w-full rounded bg-sky-600 px-3 py-2 text-sm font-medium text-white hover:bg-sky-500"
          >
            Go to sign in
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 p-6">
      <div className="w-full max-w-md">
        <div className="mb-6 flex flex-col items-center text-center">
          <KeyRound className="mb-3 h-9 w-9 text-amber-400" aria-hidden="true" />
          <h1 className="text-lg font-semibold text-slate-100">Choose a new password</h1>
          <p className="mt-2 max-w-sm text-sm text-slate-400">
            {user?.email} was provisioned with a temporary password. Until it is replaced,
            this account cannot use any other part of the application.
          </p>
        </div>

        <form onSubmit={submit} className="space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-6">
          <div>
            <label htmlFor="current" className="mb-1 block text-sm font-medium text-slate-300">
              Temporary password
            </label>
            <input
              id="current"
              type="password"
              autoComplete="current-password"
              required
              value={current}
              onChange={(e) => setCurrent(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
            />
          </div>

          <div>
            <label htmlFor="next" className="mb-1 block text-sm font-medium text-slate-300">
              New password
            </label>
            <input
              id="next"
              type="password"
              autoComplete="new-password"
              required
              value={next}
              onChange={(e) => setNext(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
            />
            <p className="mt-1 text-xs text-slate-500">
              At least {MIN_LENGTH} characters. A padded common word such as
              &ldquo;password12345&rdquo; is rejected.
            </p>
          </div>

          <div>
            <label htmlFor="confirm" className="mb-1 block text-sm font-medium text-slate-300">
              Confirm new password
            </label>
            <input
              id="confirm"
              type="password"
              autoComplete="new-password"
              required
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-sky-500"
            />
          </div>

          {error && (
            <p role="alert" className="rounded border border-red-900 bg-red-950 px-3 py-2 text-sm text-red-300">
              {error}
            </p>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded bg-sky-600 px-3 py-2 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-50"
          >
            {submitting ? "Changing…" : "Change password"}
          </button>

          <button
            type="button"
            onClick={() => void logout()}
            className="w-full rounded border border-slate-700 px-3 py-2 text-sm text-slate-300 hover:bg-slate-800"
          >
            Sign out
          </button>
        </form>
      </div>
    </div>
  );
}
