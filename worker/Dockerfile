# Veilguard scan worker (Cloud Run).
#
# The scanner engine is native-first and needs no runtime deps of its own, but we
# DO ship two pinned, checksum-verified security scanners (plus Supabase's
# splinter query, see the tools stage) it merges in on deep /
# upload scans: gitleaks (secrets + git history) and osv-scanner (dependency
# CVEs), plus Opengrep (code patterns, our own rules only). (No python/JVM.)
#
# IMPORTANT: build with the PARENT of both repos as the context, so the local
# `veilguard-scanner` dependency is available:
#
#   docker build -f veilguard-backend/worker/Dockerfile -t veilguard-worker .
#
# (run from the directory that contains both veilguard-backend/ and
#  veilguard-scanner/).

# ---- build stage ----
FROM node:20-slim AS build
WORKDIR /app

# Bring in the local scanner dependency (built dist is published via its files).
COPY veilguard-scanner /veilguard-scanner
# The scanner is a file: dep consumed via its built dist; install its OWN runtime
# deps (zod, etc.) so the tsc compile AND runtime can resolve them. Without this,
# the backend's zod-inferred types collapse to {} and the scanner fails at runtime.
RUN cd /veilguard-scanner && npm ci --omit=dev --no-audit --no-fund
COPY veilguard-backend/package.json veilguard-backend/package-lock.json veilguard-backend/tsconfig.json veilguard-backend/tsconfig.build.json ./
COPY veilguard-backend/shared ./shared
COPY veilguard-backend/worker ./worker
COPY veilguard-backend/functions ./functions

# `npm ci` installs the EXACT locked versions (incl. devDependencies: @types/*,
# zod, typescript) so the tsc compile resolves types identically to local; then
# prune to production-only deps for the runtime stage. (A bare `npm install`
# without the lockfile drifts dependency versions and breaks type resolution.)
RUN npm ci --no-audit --no-fund \
  && npx tsc -p tsconfig.build.json \
  && npm prune --omit=dev

# ---- tools stage: fetch + checksum-verify the pinned security scanners ----
# Done in a throwaway alpine stage so curl never lands in the runtime image. The
# binaries are static, so they run fine when copied into the node:20-slim runtime.
FROM alpine:3.20 AS tools
RUN apk add --no-cache curl unzip
# Pin EXACT versions + SHA256 (from each release's published checksums). Bump both
# together when upgrading.
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OSV_VERSION=2.6.0
ARG OSV_SHA256=ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108
RUN set -eux; \
    curl -fsSL -o /tmp/gitleaks.tar.gz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
    chmod +x /usr/local/bin/gitleaks; \
    curl -fsSL -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64"; \
    echo "${OSV_SHA256}  /usr/local/bin/osv-scanner" | sha256sum -c -; \
    chmod +x /usr/local/bin/osv-scanner; \
    /usr/local/bin/gitleaks version; \
    /usr/local/bin/osv-scanner --version
# Opengrep (LGPL-2.1), run unmodified as a separate program with ONLY our own
# rules (veilguard-scanner/opengrep-rules). Binary + its LICENSE pinned by SHA256.
ARG OPENGREP_VERSION=1.33.1
ARG OPENGREP_SHA256=46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808
ARG OPENGREP_LICENSE_SHA256=20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331
RUN set -eux; \
    curl -fsSL -o /usr/local/bin/opengrep \
      "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_x86"; \
    echo "${OPENGREP_SHA256}  /usr/local/bin/opengrep" | sha256sum -c -; \
    chmod +x /usr/local/bin/opengrep; \
    mkdir -p /vendor/licenses; \
    curl -fsSL -o /vendor/licenses/opengrep-LICENSE \
      "https://raw.githubusercontent.com/opengrep/opengrep/v${OPENGREP_VERSION}/LICENSE"; \
    echo "${OPENGREP_LICENSE_SHA256}  /vendor/licenses/opengrep-LICENSE" | sha256sum -c -
# Nuclei (MIT) + a hand-picked set of nuclei-templates (MIT), Launch Check only.
# Only the templates in worker/nuclei-templates.sha256 are fetched, each checked
# by SHA256 at the pinned tag; the full template library is never installed.
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_TEMPLATES_TAG=v10.5.1
ARG NUCLEI_LICENSE_SHA256=5fa6644d2dd1987a79c06f4af210d2cf8cfc4ee799999029d0f9980c9cf95a2c
COPY veilguard-backend/worker/nuclei-templates.sha256 /tmp/nuclei-templates.sha256
RUN set -eux; \
    curl -fsSL -o /tmp/nuclei.zip \
      "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; \
    echo "${NUCLEI_SHA256}  /tmp/nuclei.zip" | sha256sum -c -; \
    unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin; \
    chmod +x /usr/local/bin/nuclei; \
    mkdir -p /vendor/nuclei-templates /vendor/licenses; \
    grep -E '^[0-9a-f]{64}  ' /tmp/nuclei-templates.sha256 | while read -r sum path; do \
      mkdir -p "/vendor/nuclei-templates/$(dirname "$path")"; \
      curl -fsSL -o "/vendor/nuclei-templates/$path" \
        "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/${NUCLEI_TEMPLATES_TAG}/$path"; \
    done; \
    (cd /vendor/nuclei-templates && grep -E '^[0-9a-f]{64}  ' /tmp/nuclei-templates.sha256 | sha256sum -c -); \
    curl -fsSL -o /vendor/licenses/nuclei-LICENSE \
      "https://raw.githubusercontent.com/projectdiscovery/nuclei/v${NUCLEI_VERSION}/LICENSE.md"; \
    echo "${NUCLEI_LICENSE_SHA256}  /vendor/licenses/nuclei-LICENSE" | sha256sum -c -
# Supabase splinter (PostgreSQL License): the Security Advisor's catalog checks,
# pinned to a commit + SHA256. Only run read-only (see shared/src/splinter.ts).
# Downloaded at build time, never committed.
ARG SPLINTER_COMMIT=cd238c833d279c22863d46d7692d6d1d4ec39f6b
ARG SPLINTER_SHA256=d8d558baad3e03832e521c527907fa50a9a172fabd899dd0f5c2504a5a0e9349
RUN set -eux; \
    mkdir -p /vendor; \
    curl -fsSL -o /vendor/splinter.sql \
      "https://raw.githubusercontent.com/supabase/splinter/${SPLINTER_COMMIT}/splinter.sql"; \
    echo "${SPLINTER_SHA256}  /vendor/splinter.sql" | sha256sum -c -

# ---- runtime stage ----
FROM node:20-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app

# `git` is required at runtime for real GitHub clones during deep scans (the
# slim base image doesn't ship it); ca-certificates for HTTPS to GitHub/Supabase.
RUN apt-get update \
  && apt-get install -y --no-install-recommends git ca-certificates \
  && rm -rf /var/lib/apt/lists/*

COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
COPY --from=build /veilguard-scanner /veilguard-scanner

# Pinned, checksum-verified security scanners (see tools stage). The scanner
# detects them on PATH and merges their findings on deep/upload scans.
COPY --from=tools /usr/local/bin/gitleaks /usr/local/bin/osv-scanner /usr/local/bin/opengrep /usr/local/bin/nuclei /usr/local/bin/
COPY --from=tools /vendor/nuclei-templates ./vendor/nuclei-templates
ENV NUCLEI_TEMPLATES_DIR=/app/vendor/nuclei-templates
COPY --from=tools /vendor/licenses ./vendor/licenses
COPY --from=tools /vendor/splinter.sql ./vendor/splinter.sql
ENV SPLINTER_SQL_PATH=/app/vendor/splinter.sql
# Licenses and credits for the bundled tools and the vulnerability data shown.
COPY veilguard-backend/THIRD_PARTY_NOTICES.md ./THIRD_PARTY_NOTICES.md

# Cloud Run injects PORT; default matches config.ts.
ENV PORT=8081
EXPOSE 8081
USER node
CMD ["node", "dist/worker/src/index.js"]
