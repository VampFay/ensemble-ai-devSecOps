FROM node:20-slim AS frontend-builder
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim AS runtime
WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/

RUN apt-get update && apt-get install -y --no-install-recommends \
      nodejs php-cli curl \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY app.py demo_replay.py run_agents.py ./
COPY ensemble_ai/ ./ensemble_ai/
COPY mock_app/ ./mock_app/
COPY waf_rules/ ./waf_rules/
COPY --from=frontend-builder /frontend/dist ./frontend/dist

RUN useradd --create-home --shell /bin/sh appuser \
    && mkdir -p /app/scratch /app/waf_rules /app/reports \
    && chown -R appuser:appuser /app

USER appuser
EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS "http://localhost:${PORT:-8501}/health" || exit 1

CMD ["sh", "-c", "exec uv run --no-sync uvicorn app:app --host 0.0.0.0 --port ${PORT:-8501}"]
