# syntax=docker/dockerfile:1

# ---- build ----
FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod ./
# No third-party dependencies: nothing to download.
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
      -ldflags "-s -w -X github.com/Dhiva-Labs/pq-tls-proxy/internal/version.Version=${VERSION}" \
      -o /out/pqproxy ./cmd/pqproxy \
 && /out/pqproxy version

# ---- runtime ----
# distroless/static: no shell, no package manager, CA certificates included,
# runs as the unprivileged "nonroot" user (UID 65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/pqproxy /usr/local/bin/pqproxy
# Numeric UID/GID so Kubernetes runAsNonRoot can verify the user.
USER 65532:65532
# Public TLS listener and admin endpoint (bind admin to 0.0.0.0 inside the
# container only if you need to scrape it from outside; see README).
EXPOSE 8443 9090
ENTRYPOINT ["/usr/local/bin/pqproxy"]
CMD ["-config", "/etc/pqproxy/pqproxy.json"]
