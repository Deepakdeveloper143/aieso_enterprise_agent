import react from "@vitejs/plugin-react";
import path from "path";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  root: path.resolve(__dirname, "src/renderer"),
  base: "./",
  build: {
    outDir: path.resolve(__dirname, "dist/renderer"),
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      // Same-origin in dev, so the browser sends no cross-origin preflight and
      // the API's CORS allowlist is not involved. Defaults to 8000 (the port
      // `uvicorn app.main:app --port 8000` uses); override with API_TARGET when
      // the backend runs elsewhere.
      "/api": {
        target: process.env.API_TARGET || "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "src/renderer"),
    },
  },
});
