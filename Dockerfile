# One image for both the API and the ingest job; compose picks the command.

FROM ghcr.io/astral-sh/uv:0.11.19 AS uv

# Build stage: install locked dependencies and the app into /app/.venv.
FROM python:3.12-slim AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /app

# Dependencies first, so code changes don't reinstall them.
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY app ./app
RUN uv sync --frozen --no-dev --no-editable

# Runtime stage: just Python, the venv, and the scripts. No uv, no build tools.
FROM python:3.12-slim
RUN useradd --system --uid 10001 --no-create-home kev
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY scripts ./scripts
ENV PATH=/app/.venv/bin:$PATH \
    PYTHONUNBUFFERED=1
RUN mkdir -p /app/data/raw/kev /app/data/raw/epss /app/data/raw/mitre && chown -R kev /app/data
USER kev
EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
