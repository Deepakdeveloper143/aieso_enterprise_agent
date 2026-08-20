# AI-ESO backend image.
#
# Python 3.11 is required: quantcrypt ships prebuilt PQClean binaries per CPython
# ABI, and the rest of the project is pinned to the 3.11.8 runtime.
FROM python:3.11-slim AS runtime

# clamd is reached over TCP (INSTREAM); no ClamAV client binary is needed in this
# image. Keep the surface small — only what the app imports at runtime.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install dependencies first so the layer caches across code changes.
COPY requirements.txt ./
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY . .

# Run as an unprivileged user.
RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

# Apply migrations, then serve. If migrations fail the container fails fast
# rather than serving against an out-of-date schema.
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
