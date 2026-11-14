# syntax=docker/dockerfile:1
# Kyberlift API + dashboard in one image.
#
#   docker build -t kyberlift:local .
#   docker compose up            (see docker-compose.yml and docs/deployment.md)
#
# The image keeps the source-tree layout under /app because the app finds its migrations,
# dashboard build, Go analyzer source and verification fixtures relative to it.
# It contains the Go toolchain because verification builds and tests Go code.

# Go used to build the analyzer and to run verification inside the image. Keep it on a Go release
# that still receives security fixes; Kyberlift itself works with Go 1.24 or newer.
ARG GO_VERSION=1.27
ARG NODE_VERSION=22
ARG PYTHON_VERSION=3.12

# ---- Go analyzer --------------------------------------------------------------------------
# Cross-compiled on the build machine for the target architecture (no emulation needed).
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION} AS analyzer
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go/analyzer/ ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} go build -trimpath -o /out/kyberlift-go-analyzer .

# ---- dashboard ----------------------------------------------------------------------------
# The built dashboard is static files, the same for every architecture.
FROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-bookworm-slim AS web
WORKDIR /src/apps/web
COPY apps/web/package.json apps/web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY apps/web/ ./
RUN npm run build

# ---- Go toolchain for verification ----------------------------------------------------------
FROM golang:${GO_VERSION} AS gotoolchain

# ---- runtime ------------------------------------------------------------------------------
FROM python:${PYTHON_VERSION}-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 kyberlift \
 && useradd --system --uid 10001 --gid kyberlift --home-dir /home/kyberlift --create-home kyberlift \
 && mkdir -p /data /workspaces \
 && chown kyberlift:kyberlift /data

COPY --from=gotoolchain /usr/local/go /usr/local/go

WORKDIR /app
COPY pyproject.toml ./
COPY packages/ packages/
COPY infrastructure/ infrastructure/
COPY go/analyzer/ go/analyzer/
# All bundled examples, so the image can be tried without mounting anything
# (KYBERLIFT_WORKSPACES=/app/examples). examples/go is also what verification trusts.
COPY examples/ examples/
# The base image's bundled pip can lag behind security fixes; upgrade it first.
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -e ".[postgres]"
COPY --from=web /src/apps/web/dist apps/web/dist
COPY --from=analyzer /out/kyberlift-go-analyzer /usr/local/bin/kyberlift-go-analyzer

ENV PATH=/usr/local/go/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GOTOOLCHAIN=local \
    KYBERLIFT_GO_ANALYZER=/usr/local/bin/kyberlift-go-analyzer \
    KYBERLIFT_DATABASE_URL=sqlite:////data/kyberlift.db \
    KYBERLIFT_WORKSPACES=/workspaces

USER kyberlift
EXPOSE 8000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4).status == 200 else 1)"]

# `serve` refuses 0.0.0.0 until an admin account exists or KYBERLIFT_API_TOKEN is set.
# Create the admin first:  docker compose run --rm api kyberlift users add alice --role admin
CMD ["sh", "-c", "kyberlift db upgrade && exec kyberlift serve --host 0.0.0.0 --port 8000"]
