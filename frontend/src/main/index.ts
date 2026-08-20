import { app, BrowserWindow, ipcMain, shell } from "electron";
import path from "path";

const isDev = process.env.NODE_ENV === "development";
const BACKEND_URL = process.env.BACKEND_URL || "http://localhost:8000";

let mainWindow: BrowserWindow | null = null;

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1280,
    minHeight: 768,
    title: "AI-ESO",
    backgroundColor: "#0f1117",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      // The renderer loads from file:// in a packaged build, so a relative
      // `/api/v1` fetch cannot reach the backend. The backend origin is passed
      // as a launch argument the sandboxed preload can read (env vars are not
      // reliably available under sandbox), and preload re-exposes it. In dev
      // this argument is harmless — the renderer is served over http and uses
      // the Vite proxy instead.
      additionalArguments: [`--backend-url=${BACKEND_URL}`],
    },
    titleBarStyle: process.platform === "darwin" ? "hiddenInset" : "default",
  });

  if (isDev) {
    mainWindow.loadURL("http://localhost:5173");
    mainWindow.webContents.openDevTools();
  } else {
    mainWindow.loadFile(path.join(__dirname, "../../dist/renderer/index.html"));
  }

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith("https://")) {
      shell.openExternal(url);
    }
    return { action: "deny" };
  });

  mainWindow.on("closed", () => {
    mainWindow = null;
  });
}

app.whenReady().then(createWindow);

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") {
    app.quit();
  }
});

app.on("activate", () => {
  if (BrowserWindow.getAllWindows().length === 0) {
    createWindow();
  }
});

// IPC: forward API calls to FastAPI backend
ipcMain.handle("api:request", async (_event, { method, path, data }) => {
  const { default: axios } = await import("axios");
  try {
    const response = await axios({
      method,
      url: `${BACKEND_URL}${path}`,
      data,
      timeout: 30000,
    });
    return { data: response.data, status: response.status };
  } catch (error: any) {
    return {
      error: error.response?.data?.message || error.message,
      status: error.response?.status || 500,
    };
  }
});
