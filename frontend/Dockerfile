# AI-ESO frontend image — build the Vite SPA, serve it with Nginx.
#
# The renderer is the same React app the desktop shell wraps; here it is served
# as a plain web SPA. Nginx also reverse-proxies /api/ (REST + the realtime
# WebSocket) to the backend, so the browser talks to a single same-origin host.

# ---- build stage ----------------------------------------------------------
FROM node:20-alpine AS build
WORKDIR /app

# Electron is a devDependency of this repo but is irrelevant to the web build;
# skip its ~200 MB binary download so the image builds fast and small.
ENV ELECTRON_SKIP_BINARY_DOWNLOAD=1 \
    npm_config_electron_skip_binary_download=1

COPY package*.json ./
RUN npm ci

COPY . .
# Only the renderer (web SPA) is built — not the Electron main process. Output
# lands in dist/renderer (see vite.config outDir).
RUN npm run build:renderer

# ---- runtime stage --------------------------------------------------------
# Unprivileged Nginx: runs as a non-root user and listens on 8080 by default.
FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime
# Replace the default server with the SPA + API-proxy config.
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist/renderer /usr/share/nginx/html

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
