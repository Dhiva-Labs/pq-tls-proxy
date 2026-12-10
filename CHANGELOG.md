# Changelog

All notable changes to this project are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0]

Initial release.

### Added

- TLS termination with hybrid post-quantum key exchange (X25519MLKEM768) using Go's `crypto/tls`, with TLS 1.3 as the default minimum.
- `pq_mode`:
  - `prefer` (default): classical clients still connect.
  - `require`: only the hybrid group is offered, the negotiated group is verified after the handshake, and startup fails if the runtime cannot negotiate it.
- Optional `min_version: "1.2"` with ECDHE and AEAD suites only, documented as not post-quantum.
- `http` mode: reverse proxy to `http://` or `https://` upstreams.
  - HTTP/1.1 and HTTP/2 to clients.
  - WebSocket passthrough; other upgrades, including `h2c`, are never tunnelled (`allowed_upgrades`).
  - Sets `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`. Removes client-supplied `Forwarded`, all `X-Forwarded-*`, and common client-identity headers (`X-Real-IP`, `True-Client-IP`, `X-Original-URL` and others).
  - Strips hop-by-hop headers.
  - Refuses request paths with dot-segments (plain or encoded), so the upstream path prefix is a real boundary.
  - Unread HTTP/1 request bodies close the connection after the response (no request desync). Early replies (also to `Expect: 100-continue`) are delivered at once. The end of a reply without Content-Length can lag by up to 100 ms. Leftover bytes are drained afterwards, bounded by `body_idle_timeout` and 256 KiB.
  - Bounded writes on WebSockets after `101`, in both directions.
  - `read_timeout` and `write_timeout` stay hard caps while `body_idle_timeout` is on.
  - HSTS also on final responses after a relayed 1xx.
  - A cancelled request never yields an empty `200`.
  - Resource bounds: `body_idle_timeout`, `upstream_response_header_timeout` (504 on a hung upstream), `max_upstream_connections` (503 when saturated) and `max_concurrent_streams` for HTTP/2.
  - Optional `preserve_host`.
  - HSTS option, off by default: sent on proxy-generated responses too, with `max_age: "0s"` for revocation.
- `tcp` mode: TLS termination to a raw TCP upstream.
  - Optional PROXY protocol v1, off by default.
  - Idle timeout, default 10m (`0s` disables).
  - Bounded half-closed state (linger counted from the half-close) and bounded blocked writes.
  - Errors, timeouts, a client EOF without TLS `close_notify`, upstream dial or PROXY-header failures, connections refused at shutdown and the shutdown deadline abort both sides (TCP reset, no TLS `close_notify`), so truncation is distinguishable from a clean end of stream.
- PEM certificates with SNI selection.
  - All-or-nothing hot reload on SIGHUP and on file changes; a bad new certificate keeps the old one serving.
  - Failed reloads are retried until they succeed. Automatic retries are logged once per failure episode; SIGHUP reloads always log.
  - `-selfsigned` in-memory development certificate.
- Mutual TLS (`client_ca_file`). Upstream TLS verification options: custom CA, server name, and a warned-about `insecure_skip_verify`.
- Structured logging with `log/slog` (text or JSON), including the per-connection TLS version, cipher suite, key exchange group and post-quantum status.
- Separate admin listener (default `127.0.0.1:9090`) with `/healthz`, `/readyz` and Prometheus `/metrics`.
- Safe defaults:
  - handshake, read-header and idle timeouts,
  - header size limit,
  - connection limit,
  - graceful shutdown with a drain deadline.
- JSON configuration with strict decoding and full validation. Unknown keys, duplicate keys and any key outside `[a-z0-9_]` are rejected.
- `pqproxy check` subcommand: reports certificate problems and fails on expired certificates.
- Quick-start flag form and `pqproxy version`.
- Packaging:
  - multi-stage Dockerfile (distroless, numeric non-root UID 65532),
  - Docker Compose sidecar example,
  - hardened systemd unit using a static `pqproxy` group for file access,
  - Makefile and GitHub Actions CI.

[Unreleased]: https://github.com/Dhiva-Labs/pq-tls-proxy/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Dhiva-Labs/pq-tls-proxy/releases/tag/v0.1.0
