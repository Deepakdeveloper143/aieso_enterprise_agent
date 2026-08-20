import { contextBridge, ipcRenderer } from "electron";

// The backend origin the main process resolved, passed as a launch argument so
// it survives the sandbox. The renderer's API client prepends this in the
// packaged app; in dev the argument is absent-shaped ("") and paths stay
// relative for the Vite proxy.
const backendArg = process.argv.find((arg) => arg.startsWith("--backend-url="));
const backendUrl = backendArg ? backendArg.slice("--backend-url=".length) : "";

contextBridge.exposeInMainWorld("electronAPI", {
  apiRequest: (method: string, path: string, data?: unknown) =>
    ipcRenderer.invoke("api:request", { method, path, data }),

  backendUrl,
  platform: process.platform,
  version: process.env.npm_package_version || "1.0.0",
});
