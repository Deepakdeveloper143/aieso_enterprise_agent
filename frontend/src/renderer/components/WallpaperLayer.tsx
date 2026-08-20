import { BUILTIN_WALLPAPERS, useAppearance } from "../store/appearance";

/**
 * The fixed background layer behind the app shell.
 *
 * It paints only a local CSS gradient (a built-in theme) or a user-supplied
 * data-URL image — never a remote resource. A dark scrim sits on top so the
 * security UI stays readable regardless of the wallpaper chosen.
 */
export default function WallpaperLayer() {
  const {
    wallpaperKind,
    builtin,
    customImage,
    wallpaperFit,
    wallpaperPosition,
    wallpaperOpacity,
    wallpaperBlur,
    wallpaperOverlay,
  } = useAppearance();

  // "none" and "default" both fall back to the app's native slate shell, so the
  // layer renders nothing and adds no cost.
  if (wallpaperKind === "none" || wallpaperKind === "default") return null;

  let background: string | undefined;
  if (wallpaperKind === "builtin") {
    background = BUILTIN_WALLPAPERS[builtin]?.css;
  } else if (wallpaperKind === "custom" && customImage) {
    background = `url("${customImage}")`;
  }
  if (!background) return null;

  return (
    <>
      <div
        className="aieso-wallpaper"
        style={{
          background,
          backgroundSize: wallpaperKind === "custom" ? wallpaperFit : "cover",
          backgroundPosition: wallpaperPosition,
          opacity: wallpaperOpacity,
          filter: wallpaperBlur ? `blur(${wallpaperBlur}px)` : undefined,
        }}
      />
      <div className="aieso-wallpaper__overlay" style={{ opacity: wallpaperOverlay }} />
    </>
  );
}
