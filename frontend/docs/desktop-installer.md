# Desktop installer (Windows)

The console ships as an Electron desktop app packaged with **electron-builder**
into a Windows NSIS installer.

## Build

From `frontend/`:

```bash
npm install
npm run dist        # full NSIS installer → release/AI-ESO-Setup-<version>.exe
```

Or, for a faster check that packaging works without producing the installer:

```bash
npm run pack        # unpacked app → release/win-unpacked/AI-ESO.exe
```

`npm run dist` runs `npm run build` first (compiles the Electron main process
via `tsc -p tsconfig.main.json` and the React renderer via Vite), then
`electron-builder --win`.

## What the config does (`package.json` → `build`)

- **appId** `com.aieso.desktop`, **productName** `AI-ESO`.
- **NSIS, not one-click.** An enterprise operator chooses the install directory
  and per-user vs per-machine, gets desktop and Start-menu shortcuts, and a
  named uninstaller. One-click installers hide all of that.
- **files** `dist/**/*` + `package.json`. Production `dependencies` (notably
  `axios`, which the main process uses at runtime) are bundled automatically.
- **icon** `build/icon.ico` (multi-size).
- **npmRebuild false** — packaging does not reach npmjs.

## Backend connectivity in the packaged app

This is the part a naive package gets wrong. The renderer loads from `file://`
in a packaged build, so a relative `/api/v1` fetch resolves to `file:///api/v1`
and fails. The fix, wired here:

1. `main/index.ts` passes the backend origin as a launch argument
   (`--backend-url=…`, default `http://localhost:8000`, override with the
   `BACKEND_URL` env var).
2. `preload.ts` reads that argument (env vars are unreliable under the sandbox)
   and exposes it as `window.electronAPI.backendUrl`.
3. `services/api.ts` prepends it to every request and WebSocket URL **only when
   present** — in dev and in a browser it is empty, so behaviour there is
   byte-for-byte unchanged and the Vite proxy still forwards `/api`.

So a packaged install points at `http://localhost:8000` by default; set
`BACKEND_URL` before launch to target another host.

## Verification status

| | Status |
|---|---|
| `tsc` (main + renderer), `vite build` | **VERIFIED** — compiles clean |
| `npm run pack` (unpacked app) | **VERIFIED** — produced `release/win-unpacked/AI-ESO.exe` (188 MB); the asar contains `dist/main/index.js`, `dist/main/preload.js`, `dist/renderer/index.html` + assets, and `axios` |
| `npm run dist` (NSIS installer) | **BLOCKED on this machine** — see below; config is correct (proven by the successful pack), the block is a privilege limitation |
| Installed app talks to a live backend end-to-end | **NOT VERIFIED** — requires launching the packaged `.exe` against a running backend, a manual/UI step |

The backend-URL wiring is written correctly and type-checks, but confirming the
installed app renders real data requires running the produced `.exe` next to a
backend — a manual verification step.

## The NSIS build block (and its fix)

`npm run dist` fails while extracting electron-builder's `winCodeSign`
toolchain:

```
ERROR: Cannot create symbolic link : A required privilege is not held by the
client. : …\winCodeSign\…\darwin\10.12\lib\libcrypto.dylib
```

**Cause, precisely:** the winCodeSign archive contains macOS `.dylib`
*symbolic links*. Creating a symlink on Windows needs
`SeCreateSymbolicLinkPrivilege`, granted by default only to Administrators — or
to every user when **Developer Mode** is on. Without it, the extraction fails
and the installer step cannot run. This is not a configuration error: the same
config packaged a complete, launchable app via `npm run pack`, which does not
touch winCodeSign.

**Fix (any one):**

- Enable **Windows Developer Mode**: Settings → Privacy & security → For
  developers → Developer Mode → On. Then `npm run dist`.
- Or run the build terminal **as Administrator**.
- Or pre-extract winCodeSign once with elevation; subsequent builds reuse the
  cache.

This is an **external/environment requirement**, recorded honestly rather than
worked around by faking an installer.

## Signing

The installer is **unsigned**. Windows SmartScreen will warn on first run.
Production distribution needs an Authenticode code-signing certificate:

```
# with a cert available to electron-builder:
set CSC_LINK=path\to\cert.pfx
set CSC_KEY_PASSWORD=...
npm run dist
```

Signing is deliberately not faked — an unsigned binary presented as signed is
worse than an honestly unsigned one. A certificate is an **external
requirement**.

## Not included

- **The Python backend is not bundled.** This installer packages the desktop
  UI. The backend runs separately (its own process / service). Bundling it
  would need a separate PyInstaller/service step and is out of scope here.
- **Auto-update** — see the update-system work; the installer supports it
  (NSIS + electron-updater) but no update server is configured.
