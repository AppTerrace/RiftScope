# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# System deps: Node 22 + Chromium for the HTML->PDF renderer
# (app/reporting/html_to_pdf.cjs, which drives Chromium through Playwright).
# Chromium comes from the Debian archive, the same mirrors as every other package
# here, rather than Playwright's CDN: a CDN download that failed used to be
# skipped silently, and PDF export then broke at runtime ("Executable doesn't
# exist at /ms-playwright/..."). If apt works, PDF export works.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg chromium fonts-liberation \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
 && apt-get install -y --no-install-recommends nodejs \
 && rm -rf /var/lib/apt/lists/*

# uv for fast, reproducible installs.
COPY --from=ghcr.io/astral-sh/uv:0.5.11 /uv /uvx /bin/

COPY pyproject.toml uv.lock* ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --no-dev --no-install-project

# The Playwright JS package drives the system Chromium above (RS_CHROMIUM_PATH);
# it is installed in /app so `node app/reporting/html_to_pdf.cjs` resolves it,
# and its own browser download is skipped.
ENV RS_CHROMIUM_PATH=/usr/bin/chromium
RUN npm init -y >/dev/null \
 && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install playwright@1.49.1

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

# APK deep analysis (optional): jadx and apktool decompile an uploaded APK so
# its code can be reviewed and its API paths read (app/apk/decompile.py). Both
# are Java programs, so a headless JRE comes with them. Best-effort like
# Nuclei: without build-time egress they are skipped, the decompile stage
# reports itself unavailable, and the rest of the analysis is unaffected.
ARG JADX_VERSION=1.5.1
ARG APKTOOL_VERSION=2.11.1
RUN set -eux; \
    if apt-get update \
       && apt-get install -y --no-install-recommends default-jre-headless \
       && curl -fsSL -o /tmp/jadx.zip \
            "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
       && curl -fsSL -o /opt/apktool.jar \
            "https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_${APKTOOL_VERSION}.jar"; then \
        mkdir -p /opt/jadx; \
        python3 -c "import zipfile; zipfile.ZipFile('/tmp/jadx.zip').extractall('/opt/jadx')"; \
        chmod +x /opt/jadx/bin/jadx; \
        ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; \
        printf '#!/bin/sh\nexec java $JAVA_OPTS -jar /opt/apktool.jar "$@"\n' > /usr/local/bin/apktool; \
        chmod +x /usr/local/bin/apktool; \
    else \
        echo "WARNING: jadx/apktool were not installed (no build-time egress). The decompile and AI-review stages of an APK analysis will be unavailable until the image is rebuilt with network access."; \
    fi; \
    rm -rf /tmp/jadx.zip /var/lib/apt/lists/*

COPY . .

# /data/offline is where compose.yaml mounts the content volume the api and the
# worker share; a new volume takes this directory's owner.
RUN useradd --system --uid 10001 riftscope \
 && mkdir -p /data/offline \
 && chown -R riftscope /app /data/offline
USER riftscope

ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
