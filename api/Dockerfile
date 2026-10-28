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

# Playwright + Chromium render report PDFs (app/reporting/html_to_pdf.cjs).
# Installed in /app so `node app/reporting/html_to_pdf.cjs` resolves `playwright`;
# browsers live in a world-readable PLAYWRIGHT_BROWSERS_PATH because the runtime
# user below is non-root and must be able to launch Chromium.
#
# The browser + system libs are a ~160 MB download from the Playwright CDN, which
# needs build-time network egress. That step is best-effort: a restricted/offline
# build still succeeds, and PDF export degrades to a clear 503 at runtime (DOCX,
# HTML, JSON and SARIF reports are unaffected). A build with egress bakes Chromium
# in and PDF export works. The npm install skips its postinstall browser download
# so the JS package install never depends on CDN egress.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npm init -y >/dev/null \
 && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install playwright@1.49.1
RUN if npx playwright install --with-deps chromium; then \
      chmod -R a+rX /ms-playwright; \
    else \
      echo "WARNING: Playwright Chromium was not installed (no build-time egress to the Playwright CDN?). PDF export will be unavailable until the image is rebuilt with network access; other report formats are unaffected."; \
    fi

# Nuclei engine (optional, non-destructive config). Only the binary is baked in;
# templates arrive at runtime (an uploaded archive, a signed nuclei_templates
# bundle, or RS_NUCLEI_TEMPLATES_DIR), so nothing is fetched at scan time.
# Best-effort on egress: without it the engine reports unavailable and the
# baseline checks still run. Mirrors deploy/Dockerfile.api.
ARG NUCLEI_VERSION=3.11.1
RUN set -eux; \
    if curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; then \
        python3 -c "import zipfile; zipfile.ZipFile('/tmp/nuclei.zip').extract('nuclei','/usr/local/bin')"; \
        chmod +x /usr/local/bin/nuclei; \
        rm -f /tmp/nuclei.zip; \
    else \
        echo "WARNING: Nuclei was not installed (no build-time egress). The Nuclei engine will be unavailable until the image is rebuilt with network access; baseline checks are unaffected."; \
    fi

COPY . .

RUN useradd --system --uid 10001 riftscope && chown -R riftscope /app
USER riftscope

ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
