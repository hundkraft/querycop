# Stage 1: Build
FROM golang:1.25.12-alpine AS builder

RUN apk add --no-cache git

WORKDIR /app

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

# Community build: no build tags. This image contains only the Apache-2.0
# Community feature set. Official Pro/Enterprise binaries are built from a
# separate (closed-source) pipeline and distributed from querycop.com.
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /querycop ./cmd/querycop
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /querycop-cli ./cmd/querycop-cli

# Stage 2: Runtime
FROM alpine:3.19

RUN apk add --no-cache ca-certificates tzdata curl && \
    addgroup -S querycop && adduser -S querycop -G querycop

COPY --from=builder /querycop /usr/local/bin/querycop
COPY --from=builder /querycop-cli /usr/local/bin/querycop-cli

# Backwards-compat: keep the old `gatekeeper` command pointing at the new
# binary so existing docker-compose / Helm / k8s deployments that ENTRYPOINT
# `gatekeeper` keep working through one release cycle.
RUN ln -s /usr/local/bin/querycop /usr/local/bin/gatekeeper && \
    ln -s /usr/local/bin/querycop-cli /usr/local/bin/gatekeeper-cli

# Bind to 0.0.0.0 inside the container.
ENV GATEKEEPER_LISTEN_ADDR=0.0.0.0

USER querycop

# Default ports
EXPOSE 5432 8080

# Healthcheck
HEALTHCHECK --interval=10s --timeout=5s --retries=3 \
  CMD curl -f http://localhost:8080/healthz || exit 1

ENTRYPOINT ["querycop"]
