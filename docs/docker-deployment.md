# AI-ESO — Docker Deployment

Reproducible containerized deployment of the **real** AI-ESO system: the FastAPI
backend (Supervisor, agents, A2A, Quantum/PQC, Secure Vault, Secure Share,
Notifications, Alerts), the React/Vite SPA, ClamAV malware scanning, and Redis.

```
                         ┌─────────────────────────────────────────┐
  Browser ── HTTP(S) ──▶ │ frontend (Nginx)                        │
                         │   serves SPA  +  proxies /api/ ─────────┼──▶ backend (Uvicorn)
                         └─────────────────────────────────────────┘        │  │
                                                                  internal   │  │
                                    ┌───────────────────────────────────────┘  │
                                    ▼                                           ▼
                              clamav:3310  (malware scan, fail-closed)    redis:6379
                                                                                │
                              Supabase / PostgreSQL  ◀── DATABASE_URL ──────────┘ (external, managed)
```

- **Only the frontend is published.** Redis and ClamAV are never exposed. The
  backend is published in the base file for convenience and closed in production.
- **Database is external** (Supabase/PostgreSQL) — there is deliberately no
  PostgreSQL container; the app has one source of truth.
- The **Windows Endpoint Agent is not part of this stack** — it is a separate
  component that runs on customer endpoints and calls the authenticated AI-ESO
  API. Do not put it in a server container.

## Requirements

- Docker Engine 24+ and the Compose v2 plugin (`docker compose`, not
  `docker-compose`). Docker Desktop on Windows/macOS works.
- A Supabase/PostgreSQL database and its connection string.
- A Groq API key.
- ~4 GB RAM free (ClamAV holds its signature database in memory).

## Environment variables

Copy the template and fill in real values — but **only if `.env` does not
already exist**, so you never overwrite a real config:

```bash
test -f .env || cp .env.example .env
```

`.env` is gitignored and is **never** baked into an image — it is read at runtime
via `env_file`. Key variables (full list and defaults in `.env.example`):

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Async PostgreSQL URL (`postgresql+asyncpg://…`) |
| `SUPABASE_URL` / `SUPABASE_KEY` / `SUPABASE_SERVICE_KEY` | Supabase project + keys (service key is server-only) |
| `SECRET_KEY` / `JWT_SECRET_KEY` / `ENCRYPTION_KEY` | Signing / token / at-rest keys — generate strong random values |
| `GROQ_API_KEY` / `GROQ_MODEL` | LLM analysis (the LLM never acts, only explains) |
| `REDIS_URL` | Rate limiting / edge / A2A. Compose sets `redis://redis:6379/0` for the backend |
| `CLAMAV_ENABLED` / `CLAMAV_HOST` / `CLAMAV_PORT` / `CLAMAV_TIMEOUT_SECONDS` | Malware scanning (compose sets host `clamav`) |
| `ALLOWED_ORIGINS` | CORS allowlist — **never `*`** in production (e.g. `https://app.example.com`) |

Generate secrets:

```bash
openssl rand -hex 32      # SECRET_KEY
openssl rand -base64 48   # JWT_SECRET_KEY
openssl rand -base64 32   # ENCRYPTION_KEY
```

### Secret handling

Secrets come only from the environment (or Docker secrets / a cloud secret
manager). They are never hardcoded, never `COPY`-ed into an image, never
committed, and never sent to the frontend. The `SUPABASE_SERVICE_KEY` and every
signing/encryption key stay server-side.

## Local / self-hosted startup

```bash
test -f .env || cp .env.example .env   # create only if missing — never clobber a real .env
# then edit .env with real values
docker compose up -d
docker compose ps         # wait for all four services to be healthy
```

Open the app at **http://localhost:8080**. The SPA calls `/api/...` same-origin;
Nginx proxies those to the backend, including the realtime WebSocket at
`/api/v1/monitoring/stream`.

First boot is slower: ClamAV downloads its signature database before `clamd`
accepts connections (`start_period` is 180s). Until it is ready the backend
still starts; malware scanning is fail-closed, so Secure Share uploads are
blocked (not passed) while the scanner is unavailable.

## Health checks

| Service | Check | Endpoint / command |
| --- | --- | --- |
| backend | container HEALTHCHECK | `GET /api/v1/health/live` (liveness, no deps) |
| backend | detailed | `GET /api/v1/health` (DB + supervisor) |
| backend | readiness (503 until ready) | `GET /api/v1/health/ready` (DB + ≥1 agent) |
| clamav | real clamd PING | `clamdcheck.sh` |
| redis | real connectivity | `redis-cli ping` |
| frontend | Nginx | `GET /healthz` |

```bash
docker compose ps                                   # health column
curl -fsS http://localhost:8080/healthz             # frontend
curl -fsS http://localhost:8080/api/v1/health | jq  # backend via the proxy
```

Compose gates startup on health: the backend waits for `clamav` and `redis` to be
**healthy** (not merely started), which matters because ClamAV's database can
take time to initialize.

## Production

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

The prod override hardens the stack:

- **No exposed backend** — only the frontend is reachable; the backend is
  internal, reached through the Nginx proxy.
- `restart: always`, per-service **resource limits**.
- **Non-root** containers (backend runs as uid 10001; frontend uses the
  unprivileged Nginx image), `cap_drop: ALL`, `no-new-privileges`, and a
  **read-only root filesystem** with a small `tmpfs` for the few scratch paths.
- `DEBUG=false`, `LOG_JSON=true`.

Run one backend container. It hosts a single in-process Supervisor,
background-maintenance loop, monitoring bridge, and agent registry, so it uses a
single Uvicorn worker. **Scale horizontally** with more backend replicas behind
the proxy — not `--workers` — and run `alembic upgrade head` once as a one-off
when scaling out rather than on every replica start.

### TLS / reverse proxy

For a single host you can terminate TLS at the frontend Nginx directly. For the
common production shape, put a dedicated edge proxy in front — a ready
config is in [`deploy/edge-nginx.tls.conf`](../deploy/edge-nginx.tls.conf):

```
Browser ──HTTPS──▶ edge proxy (TLS) ──HTTP──▶ frontend:8080 ──▶ backend:8000
```

It redirects HTTP→HTTPS, sets HSTS, and **passes the WebSocket upgrade through
end to end** so realtime keeps working. Point it at real certificates and your
domain.

### CORS

`ALLOWED_ORIGINS` is an explicit allowlist, never `*`. In production set it to
your real origin(s), e.g. `ALLOWED_ORIGINS=https://app.example.com`.

## Persistence & backups

| Volume | Holds | Backup |
| --- | --- | --- |
| `clamav-db` | ClamAV signature database | Rebuildable (freshclam re-downloads); no backup needed |
| `redis-data` | Rate-limit / ephemeral state | Optional; not a system of record |

The **system of record is the external Supabase/PostgreSQL database** — back it
up with Supabase's own backups / `pg_dump`. No application secrets are stored in
Docker volumes.

## Logs

Structured JSON to stdout (`LOG_JSON=true`), collected by Docker:

```bash
docker compose logs -f backend
docker compose logs -f clamav      # watch freshclam + clamd on first boot
```

Logs never contain API keys, JWTs, passwords, private/encryption keys, share
secrets, or plaintext sensitive file contents.

## Upgrades

```bash
git pull
docker compose build                 # rebuild images
docker compose up -d                 # recreate changed containers
```

Database migrations run automatically on backend start (`alembic upgrade head`).
For multi-replica deployments, run migrations as a one-off instead:

```bash
docker compose run --rm backend alembic upgrade head
```

## Secure Share on Docker

The full pipeline runs inside this deployment: upload → **real ClamAV scan** →
classify → **ML-KEM-768 + HKDF-SHA-256 + AES-256-GCM** encryption via the Secure
Vault → share → redeem → decrypt → download. Keys never leave the backend/Vault
boundary and are never sent to the frontend. Malware scanning is **fail-closed**:
if `clamd` is unavailable, uploads are blocked, never silently passed.

## Quantum / PQC runtime

The backend image is **Python 3.11** — required by `quantcrypt`'s prebuilt
PQClean wheels (ML-KEM-768 / ML-DSA). Do not switch to 3.14. Verify inside the
container:

```bash
docker compose exec backend python -c "from app.agents.quantum import pqc; print(pqc.capability_report())"
```

## Live ClamAV verification

See also [malware-scanning.md](malware-scanning.md). Against the running stack:

```bash
docker compose ps clamav                              # healthy
docker compose exec clamav sh -lc "printf 'PING\n' | nc 127.0.0.1 3310"   # PONG
```

Then in the app: a clean file scans and becomes shareable; an EICAR test file is
detected and **blocked**; `docker compose stop clamav` makes uploads fail-closed;
`docker compose start clamav` restores them.

## Security hardening summary

- Non-root containers, minimal base images, `cap_drop: ALL`,
  `no-new-privileges`, read-only root fs with scoped `tmpfs` (prod).
- No privileged mode, no host Docker socket, no arbitrary host mounts.
- Private internal network; only the frontend is published; Redis and ClamAV are
  never exposed; ClamAV's unauthenticated TCP protocol stays inside the network.
- Secrets only via environment / secret manager; never in images, logs, or the
  frontend bundle.
- Resource limits and restart policies in production.

## Troubleshooting

- **`clamav` stuck `health: starting`** — first boot downloads the signature DB;
  watch `docker compose logs clamav`. The `clamav-db` volume avoids re-downloading
  on later boots.
- **Secure Share uploads all blocked** — expected while ClamAV is unavailable
  (fail-closed working correctly). Wait for `clamav` to be healthy.
- **Frontend 502 on `/api`** — the backend is not healthy yet; check
  `docker compose logs backend` (often a bad `DATABASE_URL`).
- **`/health/ready` returns 503** — the database is unreachable or no agents
  registered yet; the instance should not receive traffic until it clears.
- **CORS errors in the browser** — set `ALLOWED_ORIGINS` to the exact origin the
  browser uses.
