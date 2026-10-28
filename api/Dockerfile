# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# System deps: Node 22 for the HTML->PDF renderer (app/reporting/html_to_pdf.cjs,
# which drives Playwright + Chromium). Without this, PDF report export fails at
# runtime with "Node is not available to render a PDF".
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/*

# uv for fast, reproducible installs.
COPY --from=ghcr.io/astral-sh/uv:0.5.11 /uv /uvx /bin/

COPY pyproject.toml uv.lock* ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --no-dev --no-install-project

# Playwright + Chromium, baked into the image so PDF export works offline.
# Installed in /app so `node app/reporting/html_to_pdf.cjs` resolves `playwright`.
# Browsers live in a world-readable path (PLAYWRIGHT_BROWSERS_PATH) because the
# runtime user below is non-root and must be able to launch Chromium.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npm init -y >/dev/null \
 && npm install playwright@1.49.1 \
 && npx playwright install --with-deps chromium \
 && chmod -R a+rX /ms-playwright

COPY . .

RUN useradd --system --uid 10001 riftscope && chown -R riftscope /app
USER riftscope

ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
