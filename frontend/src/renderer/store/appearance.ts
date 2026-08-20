import { create } from "zustand";

/**
 * Appearance preferences — theme, accent, density, font, motion, and wallpaper.
 *
 * These are purely cosmetic and contain no secrets, so they live in
 * localStorage, which is exactly what the settings guidance permits for
 * non-sensitive preferences. A user-uploaded wallpaper is held as a local data
 * URL; nothing here is ever sent to the backend, and no remote image is ever
 * fetched. The store applies itself to the document root so the whole shell
 * reflects a change immediately and on the next launch.
 */

export type Theme = "dark" | "light" | "system";
export type Accent = "sky" | "emerald" | "violet" | "amber" | "rose" | "cyan";
export type Density = "compact" | "comfortable" | "spacious";
export type FontSize = "small" | "medium" | "large";
export type Animations = "on" | "reduced" | "off";
export type WallpaperKind = "default" | "none" | "builtin" | "custom";
export type BuiltinWallpaper = "soc" | "midnight" | "carbon" | "blueprint" | "minimal";
export type WallpaperFit = "cover" | "contain" | "fill";
export type WallpaperPosition = "center" | "top" | "bottom" | "left" | "right";

export interface AppearanceState {
  theme: Theme;
  accent: Accent;
  density: Density;
  fontSize: FontSize;
  animations: Animations;
  wallpaperKind: WallpaperKind;
  builtin: BuiltinWallpaper;
  /** A data: URL for a user-uploaded image, or null. Never a remote URL. */
  customImage: string | null;
  wallpaperFit: WallpaperFit;
  wallpaperPosition: WallpaperPosition;
  /** 0–1: how strongly the wallpaper shows through. */
  wallpaperOpacity: number;
  /** px of blur applied to the wallpaper for readability. */
  wallpaperBlur: number;
  /** 0–1: a dark scrim over the wallpaper so security UI stays legible. */
  wallpaperOverlay: number;

  set: (patch: Partial<AppearanceState>) => void;
  setCustomImage: (dataUrl: string | null) => void;
  resetAppearance: () => void;
}

export const ACCENTS: Record<Accent, { label: string; value: string; strong: string }> = {
  sky: { label: "SOC Blue", value: "#38bdf8", strong: "#0ea5e9" },
  emerald: { label: "Emerald", value: "#34d399", strong: "#10b981" },
  violet: { label: "Violet", value: "#a78bfa", strong: "#8b5cf6" },
  amber: { label: "Amber", value: "#fbbf24", strong: "#f59e0b" },
  rose: { label: "Rose", value: "#fb7185", strong: "#f43f5e" },
  cyan: { label: "Cyan", value: "#22d3ee", strong: "#06b6d4" },
};

// Built-in security backgrounds, expressed as local CSS gradients. No image is
// downloaded; nothing phones home.
export const BUILTIN_WALLPAPERS: Record<BuiltinWallpaper, { label: string; css: string }> = {
  soc: {
    label: "Default SOC",
    css: "radial-gradient(1200px 600px at 20% -10%, #1e293b 0%, #020617 60%), #020617",
  },
  midnight: {
    label: "Midnight",
    css: "radial-gradient(900px 500px at 80% 0%, #1e3a8a 0%, #020617 55%), #01030a",
  },
  carbon: {
    label: "Carbon",
    css: "repeating-linear-gradient(135deg, #0b0e14 0px, #0b0e14 12px, #0d1117 12px, #0d1117 24px)",
  },
  blueprint: {
    label: "Blueprint",
    css: "linear-gradient(0deg, rgba(56,189,248,0.06) 1px, transparent 1px), linear-gradient(90deg, rgba(56,189,248,0.06) 1px, transparent 1px), #041022",
  },
  minimal: {
    label: "Minimal",
    css: "#0b0f19",
  },
};

const STORAGE_KEY = "aieso.appearance";

const DEFAULTS: Omit<AppearanceState, "set" | "setCustomImage" | "resetAppearance"> = {
  theme: "dark",
  accent: "sky",
  density: "comfortable",
  fontSize: "medium",
  animations: "on",
  wallpaperKind: "default",
  builtin: "soc",
  customImage: null,
  wallpaperFit: "cover",
  wallpaperPosition: "center",
  wallpaperOpacity: 0.4,
  wallpaperBlur: 0,
  wallpaperOverlay: 0.55,
};

function load(): typeof DEFAULTS {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULTS };
    const parsed = JSON.parse(raw) as Partial<typeof DEFAULTS>;
    // Merge over defaults so a preference added in a later version is filled in
    // rather than left undefined.
    return { ...DEFAULTS, ...parsed };
  } catch {
    return { ...DEFAULTS };
  }
}

function persist(state: typeof DEFAULTS) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
  } catch {
    // A full or unavailable storage must not crash the app; the preference
    // simply will not survive the session.
  }
}

/** Apply the cosmetic preferences to <html>. Wallpaper is drawn by its layer. */
export function applyAppearance(s: {
  accent: Accent;
  animations: Animations;
  theme: Theme;
}) {
  const root = document.documentElement;
  const accent = ACCENTS[s.accent] ?? ACCENTS.sky;
  root.style.setProperty("--accent", accent.value);
  root.style.setProperty("--accent-strong", accent.strong);
  root.setAttribute("data-animations", s.animations);
  const resolved =
    s.theme === "system"
      ? window.matchMedia?.("(prefers-color-scheme: light)").matches
        ? "light"
        : "dark"
      : s.theme;
  root.setAttribute("data-theme", resolved);
}

export const useAppearance = create<AppearanceState>((set, get) => {
  const initial = load();
  return {
    ...initial,

    set: (patch) => {
      const next = { ...pick(get()), ...patch };
      persist(next);
      applyAppearance(next);
      set(patch);
    },

    setCustomImage: (dataUrl) => {
      const next = { ...pick(get()), customImage: dataUrl };
      persist(next);
      set({ customImage: dataUrl });
    },

    resetAppearance: () => {
      persist({ ...DEFAULTS });
      applyAppearance(DEFAULTS);
      set({ ...DEFAULTS });
    },
  };
});

/** The serialisable slice, without the action functions. */
function pick(s: AppearanceState): typeof DEFAULTS {
  return {
    theme: s.theme,
    accent: s.accent,
    density: s.density,
    fontSize: s.fontSize,
    animations: s.animations,
    wallpaperKind: s.wallpaperKind,
    builtin: s.builtin,
    customImage: s.customImage,
    wallpaperFit: s.wallpaperFit,
    wallpaperPosition: s.wallpaperPosition,
    wallpaperOpacity: s.wallpaperOpacity,
    wallpaperBlur: s.wallpaperBlur,
    wallpaperOverlay: s.wallpaperOverlay,
  };
}

/** Call once at startup so stored preferences take effect before first paint. */
export function initAppearance() {
  const s = useAppearance.getState();
  applyAppearance(s);

  // When the theme follows the OS ("system"), track live changes to the OS
  // colour scheme so the app flips without a reload.
  if (typeof window !== "undefined" && window.matchMedia) {
    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => {
      if (useAppearance.getState().theme === "system") {
        applyAppearance(useAppearance.getState());
      }
    };
    // addEventListener is the modern API; older Safari used addListener.
    if (mq.addEventListener) mq.addEventListener("change", onChange);
    else if (mq.addListener) mq.addListener(onChange);
  }
}
