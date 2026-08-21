# AI-ESO backend image.
#
# Python 3.11 is required: quantcrypt ships prebuilt PQClean binaries per CPython
# ABI (ML-KEM-768 / ML-DSA), and the rest of the project is pinned to the 3.11.8
# runtime. Do NOT bump to 3.14 — the PQC wheels would not resolve.
FROM python:3.11-slim AS runtime

# clamd is reached over TCP (INSTREAM); no ClamAV client binary is needed in this
# image. curl is kept only for the container HEALTHCHECK. Keep the surface small.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies first so the layer caches across code changes.
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY . .

# Run as an unprivileged user. No secrets are baked in — configuration and every
# secret arrive at runtime through the environment (see .env.example).
RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# Liveness: the process is up and serving. This probe has no external
# dependency, so a briefly-unreachable database does not get the container
# killed (readiness at /api/v1/health/ready is what gates traffic).
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8000}/api/v1/health/live" || exit 1

# Apply migrations, then serve. If migrations fail the container fails fast
# rather than serving against an out-of-date schema. No --reload in production.
#
# A single Uvicorn worker per container is deliberate: the app runs one in-process
# Supervisor, background-maintenance loop, monitoring bridge, and agent registry —
# multiple workers would duplicate those and split the in-memory rate-limit
# fallback. Scale horizontally with more backend replicas behind the frontend
# proxy, not with --workers. (Run migrations once as a one-off when scaling out.)
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
