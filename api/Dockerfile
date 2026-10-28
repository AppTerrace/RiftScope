# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# System deps for the HTML->PDF renderer (app/reporting/html_to_pdf.cjs, which
# drives Playwright + Chromium):
#   - Node 22 (via nodesource);
#   - Chromium's runtime shared libraries, by their DEBIAN names.
# We install the libraries explicitly instead of via `playwright install
# --with-deps`, because on Debian slim that command's package list still refers
# to Ubuntu-only font packages (ttf-unifont, ttf-ubuntu-font-family) that have no
# Debian candidate — apt then aborts the whole transaction and the build fails.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg \
      libnss3 libnspr4 libdbus-1-3 libatk1.0-0 libatk-bridge2.0-0 libcups2 \
      libdrm2 libgbm1 libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 \
      libxrandr2 libxcb1 libxext6 libx11-6 libpango-1.0-0 libcairo2 \
      libasound2 libatspi2.0-0 fonts-liberation \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/*

# uv for fast, reproducible installs.
COPY --from=ghcr.io/astral-sh/uv:0.5.11 /uv /uvx /bin/

COPY pyproject.toml uv.lock* ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --no-dev --no-install-project

# Playwright + Chromium render report PDFs (app/reporting/html_to_pdf.cjs).
# Installed in /app so `node app/reporting/html_to_pdf.cjs` resolves `playwright`;
# browsers live in a world-readable PLAYWRIGHT_BROWSERS_PATH because the runtime
# user below is non-root and must be able to launch Chromium.
#
# npm install skips its postinstall browser download; the browser binary is then
# fetched on its own (no --with-deps — the libs are installed above). That fetch
# is a ~140 MB download from the Playwright CDN, so it is best-effort: a build
# host without egress still succeeds and PDF export degrades to a clear 503 at
# runtime (DOCX, HTML, JSON and SARIF reports are unaffected); a build with egress
# bakes Chromium in and PDF export works.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npm init -y >/dev/null \
 && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install playwright@1.49.1
RUN if npx playwright install chromium; then \
      chmod -R a+rX /ms-playwright; \
    else \
      echo "WARNING: Chromium was not downloaded (no build-time egress to the Playwright CDN?). PDF export will be unavailable until the image is rebuilt with network access; other report formats are unaffected."; \
    fi

COPY . .

RUN useradd --system --uid 10001 riftscope && chown -R riftscope /app
USER riftscope

ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
