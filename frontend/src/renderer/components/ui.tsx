import { AlertTriangle, X } from "lucide-react";
import { useEffect } from "react";

// Small shared primitives. Kept here rather than duplicated per page so the
// dark-surface palette, the focus ring, and the error shape stay identical
// across screens — a form that looks subtly different from the one beside it
// reads as a different application.

export const inputClass =
  "w-full rounded border border-slate-700 bg-slate-950 px-2 py-1.5 text-sm text-slate-100 placeholder:text-slate-600 focus:border-sky-600 focus:outline-none";

export function Field({
  label,
  children,
  hint,
}: {
  label: string;
  children: React.ReactNode;
  hint?: string;
}) {
  return (
    <label className="block">
      <span className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-500">
        {label}
      </span>
      {children}
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </label>
  );
}

export function Dialog({
  title,
  onClose,
  wide = false,
  children,
}: {
  title: string;
  onClose: () => void;
  wide?: boolean;
  children: React.ReactNode;
}) {
  // Escape closes. A dialog that may be showing a decrypted credential needs a
  // dismissal that does not require finding the mouse first.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className={`max-h-[90vh] w-full ${
          wide ? "max-w-3xl" : "max-w-lg"
        } space-y-3 overflow-y-auto rounded-lg border border-slate-700 bg-slate-900 p-5`}
      >
        <div className="flex items-start justify-between gap-3">
          <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
          <button
            onClick={onClose}
            aria-label="Close"
            className="rounded p-1 text-slate-500 hover:bg-slate-800 hover:text-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function ErrorBanner({
  error,
  hint,
  className = "",
}: {
  error: Error;
  hint?: string;
  className?: string;
}) {
  return (
    <div
      className={`flex items-start gap-2 rounded border border-red-900 bg-red-950 p-3 text-sm text-red-300 ${className}`}
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <div className="min-w-0">
        <p className="break-words">{error.message}</p>
        {hint && <p className="mt-1 text-xs text-red-400/80">{hint}</p>}
      </div>
    </div>
  );
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return "—";
  return new Date(value).toLocaleDateString();
}

export function formatDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  return new Date(value).toLocaleString();
}
