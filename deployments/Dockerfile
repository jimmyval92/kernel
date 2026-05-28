# Stage 1: Build Go binary
FROM golang:1.22-alpine AS go-builder
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=1 apk add gcc musl-dev && CGO_ENABLED=1 go build -o kernel ./cmd/proxy/

# Stage 2: Build dashboard
FROM node:22-alpine AS dashboard-builder
WORKDIR /app
COPY ../apps/agentvault-dashboard/package.json ../apps/agentvault-dashboard/package-lock.json* ./
RUN npm ci || npm install
COPY ../apps/agentvault-dashboard/ ./
RUN npm run build

# Stage 3: Minimal runtime
FROM alpine:3.20
RUN apk --no-cache add ca-certificates
WORKDIR /app
COPY --from=go-builder /app/kernel .
COPY --from=dashboard-builder /app/dist ./dashboard/dist
COPY config/ ./config/

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://localhost:8080/health || exit 1

ENTRYPOINT ["./kernel"]
CMD ["-config", "/app/config/vault.yaml", "-policies", "/app/config/policies/"]
