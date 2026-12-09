# Ensemble AI — Docker image for Fly.io / Render / Railway
#
# Multi-stage build keeps the final image small (~250 MB).

FROM python:3.11-slim AS base

# System deps for Semgrep (needs libc + libffi) and runtime exploit subprocesses
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl \
        nodejs \
    && rm -rf /var/lib/apt/lists/*

# uv for fast dependency install (pinned version)
COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /usr/local/bin/uv

WORKDIR /app

# Install Python deps first (better layer caching)
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev

# Copy the rest of the source
COPY . .

# Pre-built frontend is already in frontend/dist/ (committed to repo)
# Create non-root user and ensure write access to runtime directories
RUN groupadd --system appuser \
    && useradd --system --gid appuser --home-dir /app --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/scratch /app/waf_rules /app/reports \
    && chown -R appuser:appuser /app/scratch /app/waf_rules /app/reports

USER appuser

# Health check — Railway/Render/Fly all support HTTP health probes
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${PORT:-8501}/health || exit 1

EXPOSE 8501

# Default to web process (override with `flyctl deploy --dockerfile-arg CMD=worker` for the agent swarm)
CMD ["uv", "run", "--no-sync", "uvicorn", "app:app", "--host=0.0.0.0", "--port=8501"]
