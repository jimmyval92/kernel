# syntax=docker/dockerfile:1.7
#
# Kernel proxy — Cloud Run-ready multi-stage build.
#
# Layout (one binary, stateless):
#   builder  golang:1.25-alpine   compile static linux/amd64 binary, CGO off
#   runtime  distroless/static    ~2MB base + Go binary, nonroot, no shell
#
# Build context = the kernel repo root. The dashboard is a SEPARATE Cloud Run
# service shipped from the kernel-dashboard repo; this image deliberately does
# NOT bundle dashboard/dist (the proxy's SPA-fallback handler will 404 for any
# dashboard request, which is correct — api.onkernel.ai is for SDK + dashboard
# API, app.onkernel.ai serves the SPA).
#
# Targeted image size: <50MB (binary ~30-40MB + distroless ~2MB).
#
# Build locally from the repo root:
#   docker build -f deployments/Dockerfile -t kernel-proxy:dev .
#
# Cloud Run injects $PORT (defaults to 8080). The proxy currently reads -port
# as a flag and ignores $PORT, so we pin -port=8080 here; Cloud Run's default
# matches. Reading $PORT in main.go is filed as a separate PSE follow-up.

# ---------------------------------------------------------------------------
# Stage 1: builder
# ---------------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder

# git is required by `go build` when modules pull from VCS-only sources; ca-
# certificates so `go mod download` can verify TLS to proxy.golang.org.
RUN apk add --no-cache git ca-certificates

WORKDIR /src

# Pull deps in their own layer so source-only edits don't bust the cache.
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go mod download

# Source. Restrict to what's actually compiled in — keeps the build context
# small and prevents accidentally pulling tmp/ or examples/ into the layer.
COPY cmd/      ./cmd/
COPY internal/ ./internal/

# Static linux/amd64 binary (Cloud Run only runs amd64 today).
#   CGO_ENABLED=0     no libc dep → distroless/static works (no /lib/ld-musl)
#   -trimpath         reproducible builds — strips local paths from binary
#   -ldflags -s -w    strip debug + symbol tables → ~30% smaller binary
#   -tags timetzdata  embed IANA tz data (distroless/static ships no zoneinfo)
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build \
      -trimpath \
      -tags timetzdata \
      -ldflags="-s -w" \
      -o /out/kernel \
      ./cmd/proxy

# ---------------------------------------------------------------------------
# Stage 2: runtime
# ---------------------------------------------------------------------------
# distroless/static-debian12 — no shell, no package manager, no libc.
# :nonroot — drops to UID/GID 65532. Cloud Run respects USER directive.
# Image is pinned by digest in CI/CD; here we use the floating tag for dev
# clarity. (Replace with @sha256:... in the deploy-on-tag workflow.)
FROM gcr.io/distroless/static-debian12:nonroot

# Vault config is the only runtime file dependency. Migrations are embedded
# in the binary (//go:embed in internal/database/migrate.go).
WORKDIR /app
COPY --from=builder /out/kernel ./kernel
COPY config/ ./config/

# Cloud Run sets $PORT (default 8080). Documentary only — Cloud Run uses it
# to wire up its load balancer, not to publish.
EXPOSE 8080

# Run as nonroot (already the default for :nonroot tag, but explicit is safer
# if someone ever swaps the base).
USER nonroot:nonroot

# distroless has no shell → no Dockerfile HEALTHCHECK possible without
# bundling a probe binary. Cloud Run does its own /health probe via the
# service config, and `docker run` users can curl :8080/health from the
# host. The proxy's /health handler returns 200 OK with body "OK".

ENTRYPOINT ["/app/kernel"]
CMD ["-config", "/app/config/vault.yaml", "-port", "8080"]
