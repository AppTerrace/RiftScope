# syntax=docker/dockerfile:1
# Playwright's driver, installed where npm is and copied from there: npm and
# the modules it carries inside itself never enter the image below. The
# driver's own browser download is skipped; it drives Debian's Chromium.
FROM node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS playwright
WORKDIR /app
RUN npm init -y >/dev/null \
 && PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm install playwright@1.63.0

# Every image this file starts from is named by tag and by digest, and Debian
# packages come from one dated snapshot, as in deploy/Dockerfile.api: move the
# two files together.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# Debian packages come from one dated snapshot of the archive, not from the
# archive as it stands on the day of the build: two builds of one commit
# install the same Chromium, and a newer one arrives by a commit that changes
# the two values below together (the build stops if they disagree). The image
# scan in CI says when the snapshot has grown old (docs/adr/0020).
# To move: pick a later time, build, and read the version that
# `apt-cache policy chromium` names.
ARG DEBIAN_SNAPSHOT=20261211T120000Z
ARG CHROMIUM_VERSION=156.0.8078.149-1~deb13u1
RUN set -eux; \
    sources=/etc/apt/sources.list.d/debian.sources; \
    sed -i \
      -e "s|^URIs: http://deb.debian.org/debian-security\$|URIs: https://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT}|" \
      -e "s|^URIs: http://deb.debian.org/debian\$|URIs: https://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}|" \
      "$sources"; \
    # A base image whose sources are written another way must not fall back,
    # unnoticed, to the archive of the day.
    [ "$(grep -c "^URIs: https://snapshot.debian.org/archive/debian.*/${DEBIAN_SNAPSHOT}\$" "$sources")" = 2 ]; \
    if grep -q "deb.debian.org" "$sources"; then exit 1; fi; \
    # A snapshot's Release file is past its Valid-Until by design.
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/10snapshot

# System deps: Node 22 + Chromium for the HTML->PDF renderer
# (app/reporting/html_to_pdf.cjs, which drives Chromium through Playwright).
# Chromium comes from the Debian archive, the same mirrors as every other package
# here, rather than Playwright's CDN: a CDN download that failed used to be
# skipped silently, and PDF export then broke at runtime ("Executable doesn't
# exist at /ms-playwright/..."). If apt works, PDF export works.
# The packages the base image came with are brought to the snapshot's level
# first: Debian publishes a security fix sooner than the base image is rebuilt.
RUN apt-get update && apt-get -y upgrade && apt-get install -y --no-install-recommends \
      ca-certificates curl "chromium=${CHROMIUM_VERSION}" fonts-liberation \
 && rm -rf /var/lib/apt/lists/*

# pip is not used: uv installs the environment below and nothing is installed
# at runtime. It leaves the image, with the libraries it carries inside itself.
RUN python -m pip uninstall -y --root-user-action=ignore pip

# Node 22, taken from Node's official image rather than installed by a script
# fetched and run as root at build time. The program alone: npm stays in the
# stage above, because nothing is installed when the image runs.
COPY --from=node:22-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 /usr/local/bin/node /usr/local/bin/node
RUN node --version

# uv for fast, reproducible installs.
COPY --from=ghcr.io/astral-sh/uv:0.5.11@sha256:0ac957607303916420297a4c9c213bb33fbd3c888f9cd7f4f7273596ebf42b85 /uv /uvx /bin/

COPY pyproject.toml uv.lock* ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --no-dev --no-install-project

# The Playwright JS package drives the system Chromium above (RS_CHROMIUM_PATH);
# it is in /app so that `node app/reporting/html_to_pdf.cjs` resolves it.
ENV RS_CHROMIUM_PATH=/usr/bin/chromium
COPY --from=playwright /app/package.json /app/package-lock.json ./
COPY --from=playwright /app/node_modules ./node_modules

# Nuclei engine (optional, non-destructive config). Only the binary is baked in;
# templates arrive at runtime (an uploaded archive, a signed nuclei_templates
# bundle, or RS_NUCLEI_TEMPLATES_DIR), so nothing is fetched at scan time.
# Best-effort on egress: without it the engine reports unavailable and the
# baseline checks still run. Mirrors deploy/Dockerfile.api.
# The checksum is the one the release publishes for this file
# (nuclei_${NUCLEI_VERSION}_checksums.txt); change it with the version.
# RS_REQUIRE_ENGINES=1 makes each of the three downloads below (Nuclei, jadx and
# apktool, ZAP) a condition of the build: an image that is released must not
# come out without an engine because a download failed that day. Left at 0, a
# build without egress still succeeds and says what it left out.
ARG RS_REQUIRE_ENGINES=0
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
RUN set -eux; \
    if curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
       && echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c -; then \
        python3 -c "import zipfile; zipfile.ZipFile('/tmp/nuclei.zip').extract('nuclei','/usr/local/bin')"; \
        chmod +x /usr/local/bin/nuclei; \
    else \
        echo "WARNING: Nuclei was not installed (no build-time egress, or the download is not the release it should be). The Nuclei engine will be unavailable until the image is rebuilt with network access; baseline checks are unaffected."; \
        if [ "$RS_REQUIRE_ENGINES" = "1" ]; then echo "RS_REQUIRE_ENGINES=1: the build stops here."; exit 1; fi; \
    fi; \
    rm -f /tmp/nuclei.zip

# APK deep analysis (optional): jadx and apktool decompile an uploaded APK so
# its code can be reviewed and its API paths read (app/apk/decompile.py). Both
# are Java programs, so a headless JRE comes with them. Best-effort like
# Nuclei: without build-time egress they are skipped, the decompile stage
# reports itself unavailable, and the rest of the analysis is unaffected.
# Each download is held to a checksum, as Nuclei's and ZAP's are; change it
# with the version. apktool's is the one its release notes publish
# (apktool.org/blog), and the same file is on GitHub and Bitbucket. jadx
# publishes none: this is the release asset's as downloaded on 2026-12-11.
ARG JADX_VERSION=1.5.7
ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
ARG APKTOOL_VERSION=2.11.1
ARG APKTOOL_SHA256=56d59c524fc764263ba8d345754d8daf55b1887818b15cd3b594f555d249e2db
RUN set -eux; \
    if apt-get update \
       && apt-get install -y --no-install-recommends default-jre-headless \
       && curl -fsSL -o /tmp/jadx.zip \
            "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
       && echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c - \
       && curl -fsSL -o /tmp/apktool.jar \
            "https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_${APKTOOL_VERSION}.jar" \
       && echo "${APKTOOL_SHA256}  /tmp/apktool.jar" | sha256sum -c -; then \
        mv /tmp/apktool.jar /opt/apktool.jar; \
        mkdir -p /opt/jadx; \
        python3 -c "import zipfile; zipfile.ZipFile('/tmp/jadx.zip').extractall('/opt/jadx')"; \
        chmod +x /opt/jadx/bin/jadx; \
        ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; \
        printf '#!/bin/sh\nexec java $JAVA_OPTS -jar /opt/apktool.jar "$@"\n' > /usr/local/bin/apktool; \
        chmod +x /usr/local/bin/apktool; \
    else \
        echo "WARNING: jadx/apktool were not installed (no build-time egress, or a download that does not match its checksum). The decompile and AI-review stages of an APK analysis will be unavailable until the image is rebuilt with network access."; \
        if [ "$RS_REQUIRE_ENGINES" = "1" ]; then echo "RS_REQUIRE_ENGINES=1: the build stops here."; exit 1; fi; \
    fi; \
    rm -rf /tmp/jadx.zip /tmp/apktool.jar /var/lib/apt/lists/*

# ZAP (optional): the passive-scan engine a plan can ask for beside Nuclei
# (app/scanning/zap.py). It is started once per scan as `zap.sh -cmd`, runs a
# plan through that scan's scope proxy and exits; nothing of it stays running.
# It needs the JRE installed above (Java 17 or later). Best-effort like Nuclei:
# without build-time egress, or if the download is not the release it should
# be, ZAP is left out, plans cannot include it, and everything else works.
# The checksum is the one ZAP publishes for this release (ZapVersions.xml).
ARG ZAP_VERSION=2.17.0
ARG ZAP_SHA256=efe799aaa3627db683b43f00c9c210aea0b75c00cc8f0a0f0434d12bb3ddde5a
RUN set -eux; \
    if command -v java >/dev/null \
       && curl -fsSL -o /tmp/zap.tar.gz \
            "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
       && echo "${ZAP_SHA256}  /tmp/zap.tar.gz" | sha256sum -c -; then \
        mkdir -p /opt/zap; \
        tar -xzf /tmp/zap.tar.gz -C /opt/zap --strip-components=1 --no-same-owner; \
        printf '#!/bin/sh\nexec /opt/zap/zap.sh "$@"\n' > /usr/local/bin/zap.sh; \
        chmod +x /usr/local/bin/zap.sh; \
    else \
        echo "WARNING: ZAP was not installed (no build-time egress, no JRE, or a download that does not match its checksum). Scan plans cannot include ZAP until the image is rebuilt with network access; everything else is unaffected."; \
        if [ "$RS_REQUIRE_ENGINES" = "1" ]; then echo "RS_REQUIRE_ENGINES=1: the build stops here."; exit 1; fi; \
    fi; \
    rm -f /tmp/zap.tar.gz

COPY . .

# What About shows as this installation's build: set by whoever builds the
# image (a tag and a commit). Declared after the copy, so that naming a build
# does not undo the layers above.
ARG RS_BUILD=""
ENV RS_BUILD=${RS_BUILD}

# /data/offline is where compose.yaml mounts the content volume the api and the
# worker share; a new volume takes this directory's owner.
RUN useradd --system --uid 10001 riftscope \
 && mkdir -p /data/offline \
 && chown -R riftscope /app /data/offline
USER riftscope

ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && python -m app.dbroles ensure && python -m app.seed && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
