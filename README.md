# pq-tls-proxy

`pqproxy` is a drop-in reverse proxy that terminates TLS with **hybrid post-quantum key exchange (X25519MLKEM768)** in front of existing applications, without code changes to the application. It has two modes: an HTTP reverse proxy (HTTP/1.1 and HTTP/2 to clients, WebSockets supported) and a raw TCP mode for non-HTTP legacy protocols.

It is a single static Go binary built only on the Go standard library (`crypto/tls`). It has no third-party dependencies and contains no hand-written cryptography.

## Why hybrid post-quantum key exchange

**Harvest now, decrypt later.** An attacker can record encrypted traffic today and keep it until a cryptographically relevant quantum computer can break the classical key exchange (ECDHE) that protected it. Data that must stay confidential for years, such as health records, credentials, financial or legal data and trade secrets, is already exposed to this threat, even though no such computer exists yet.

**Hybrid means no regression.** X25519MLKEM768 combines classical X25519 with ML-KEM-768 (FIPS 203). The session key is derived from both, so the connection stays secure as long as *either* algorithm holds. You gain protection against future quantum attacks without betting everything on a newer algorithm. Clients that do not support it can still fall back to classical X25519 (in the default `prefer` mode).

## 60-second quick start

```sh
# Build (Go 1.25+), or use the Docker image below
make build                      # -> bin/pqproxy (static, CGO_ENABLED=0)

# Something to protect
python3 -m http.server 8080 --bind 127.0.0.1 &

# Trial run with an in-memory self-signed certificate (development only)
./bin/pqproxy -listen 127.0.0.1:8443 -upstream http://127.0.0.1:8080 -selfsigned

# With real certificates
./bin/pqproxy -listen :8443 -upstream http://127.0.0.1:8080 -cert cert.pem -key key.pem
```

```sh
curl -k https://127.0.0.1:8443/    # -k only because of the self-signed dev certificate
```

For anything beyond a single listener, use a config file:

```sh
pqproxy check -config pqproxy.json     # validate, load certificates, print warnings; exit 1 if invalid or a certificate has expired
pqproxy -config pqproxy.json
pqproxy version                        # also reports whether X25519MLKEM768 is available
```

Signals: `SIGHUP` reloads certificates. `SIGTERM`/`SIGINT` shut down gracefully (a second signal skips the drain).

## Verifying that post-quantum key exchange is negotiated

**With OpenSSL 3.5 or later** (earlier versions do not support ML-KEM):

```console
$ openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768 -brief </dev/null
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_128_GCM_SHA256
Negotiated TLS1.3 group: X25519MLKEM768
```

In `require` mode, a classical-only client is refused during the handshake:

```console
$ openssl s_client -connect 127.0.0.1:8443 -groups X25519 -brief </dev/null
...:ssl/tls alert handshake failure:...:SSL alert number 40
```

**In the proxy logs**, every handshake is logged with the negotiated parameters:

```
level=INFO msg="tls handshake complete" listener=web remote=127.0.0.1:47462 sni=localhost tls_version="TLS 1.3" cipher_suite=TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 pq=true alpn=h2 resumed=false
level=INFO msg="tls handshake failed" listener=web remote=127.0.0.1:47468 reason=no_shared_group error="tls: no key exchanges supported by both client and server"
```

**In metrics** (admin listener, default `127.0.0.1:9090`):

```console
$ curl -s 127.0.0.1:9090/metrics | grep handshakes_total
pqproxy_tls_handshakes_total{listener="web",group="X25519MLKEM768",pq="true"} 1832
pqproxy_tls_handshakes_total{listener="web",group="X25519",pq="false"} 41
```

The ratio of `pq="true"` to `pq="false"` shows how much of your traffic is protected. It also tells you when switching a listener to `require` is safe.

## How it works

- **TLS policy.** TLS 1.3 is the minimum by default. The supported groups are X25519MLKEM768, X25519 and P-256. Go's `crypto/tls` ignores the order of `CurvePreferences` and always selects the hybrid group when the client supports it, sending a HelloRetryRequest if the client did not include a hybrid key share up front.
- **`pq_mode: "prefer"`** (default): PQ-capable clients get X25519MLKEM768. Other clients still connect with classical X25519 or P-256.
- **`pq_mode: "require"`**: the server offers **only** X25519MLKEM768 and only TLS 1.3, so a client without hybrid support fails the handshake with a `handshake_failure` alert and never reaches the upstream. As defense in depth, the negotiated group is also checked after every handshake (including session resumption) before any byte is proxied.
- **`min_version: "1.2"`**: allows TLS 1.2 clients with ECDHE and AEAD cipher suites only. **TLS 1.2 connections are never post-quantum.** Use this only for legacy clients you cannot upgrade. It cannot be combined with `require`.
- At startup pqproxy runs an in-memory self-test handshake restricted to X25519MLKEM768. If the runtime cannot negotiate it (for example with `GODEBUG=tlsmlkem=0`), startup fails when any listener uses `require`; otherwise pqproxy logs a warning.

### HTTP mode

- Reverse proxy built on `net/http/httputil` to an `http://` or `https://` upstream. An optional path prefix in the upstream URL is prepended to every request path. The prefix must be a clean path.
- **Dot-segments are refused.** A request path with a `.` or `..` segment gets `400 Bad Request` and never reaches the upstream. This covers plain, percent-encoded (`%2e`), hidden-behind-encoded-separator (`..%2f`, `..%5c`) and path-parameter (`..;`) forms. As a result, the upstream prefix is a real boundary: a client cannot climb out of `/app` to a sibling path on the same server. Standard clients normalize dot-segments before sending, so normal traffic is unaffected.
- HTTP/1.1 and HTTP/2 to clients (ALPN). HTTP/1.1 to the upstream.
- **Only WebSocket upgrades are passed through** by default (configurable with `allowed_upgrades`).
  - For any other `Upgrade` request, `Upgrade` and `Connection` are removed and the request is proxied as a normal one. `HTTP2-Settings` is always removed.
  - A `101` from the upstream to a protocol that is not allowed becomes a `502`.
  - `h2c` can never be allowed, because it would give the client an unparsed HTTP/2 tunnel to the upstream that bypasses all header handling.
- **Forwarding headers.** These client-supplied headers are removed from every request:
  - `Forwarded`, and every header starting with `X-Forwarded-` (such as `-For`, `-Host`, `-Proto`, `-Port`, `-Prefix`, `-Ssl`, `-Scheme`, `-Server`);
  - `X-Real-IP`, `X-Client-IP`, `True-Client-IP`, `X-Cluster-Client-IP` and `X-Original-Forwarded-For`;
  - `X-Original-URL`, `X-Rewrite-URL`, `Front-End-Https` and `HTTP2-Settings`.

  pqproxy then sets exactly three headers: `X-Forwarded-For` (the client IP), `X-Forwarded-Proto: https` and `X-Forwarded-Host` (the Host the client requested).
- Hop-by-hop headers (`Connection` and the headers it names, `Keep-Alive`, `Proxy-*`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) are removed in both directions. The upstream `Host` is the upstream address unless `preserve_host` is set.
- No body size limits are added; bodies are streamed. `Accept-Encoding` and compressed bodies pass through unchanged. `HTTP_PROXY` environment variables are ignored.
- **Unread request bodies never desynchronize a connection.** If the response starts while the client may still be sending its HTTP/1 body (an early upstream reply such as 401/413, or an error from the proxy), pqproxy adds `Connection: close` and delivers the response at once, with or without a `Content-Length` (chunked or close-delimited replies too). This includes a request with `Expect: 100-continue` whose body never comes. If the upstream's reply is cut off, the client connection is closed at once, so it sees the truncation without waiting.

  Only after the reply does it discard leftover body bytes, for at most `body_idle_timeout`. They are never parsed as another request. A cancelled request (client gone or half-closed) gets an error status, never an empty `200`. Details of the discard:
  - net/http discards at most 256 KiB of leftover body. With more left, it closes the connection after a short delay (about 500 ms) instead of draining.
  - After a reply with a `Content-Length` (`0` included) or a `204`/`304`, this works for Content-Length and chunked uploads alike, also on a slow uplink.
  - After any other reply without `Content-Length`, the end of the reply can lag by up to 100 ms while a body read is still in flight. That read gets at most 100 ms, so a chunked uploader whose next TLS record takes longer (a slow uplink, or pauses between chunks) can have its connection closed without the drain.
- **Resource bounds** (all configurable):
  - **Request body:** each read must make progress within `body_idle_timeout` (60s). A stalled body gets `408` after one `body_idle_timeout`, the connection is closed, and it is not counted as an upstream error.
  - **Response:** each write must make progress within the same `body_idle_timeout`, so a client that stops reading is disconnected. Long uploads, long downloads, and quiet SSE or long-poll streams are unaffected as long as data moves when it is sent. Writes to the upstream (request bodies) have the same bound.
  - **WebSockets (after `101`):** every write, to the client and to the upstream, must make progress within `body_idle_timeout`. A side that stops reading while the other keeps sending is disconnected, which frees the upstream connection and its slot. A quiet but healthy WebSocket, where nothing is pending or the peer keeps reading, stays up indefinitely; there is no inactivity limit. This matches tcp mode's bounded writes.
  - **Hard caps:** `read_timeout` and `write_timeout`, if set, stay hard caps on the whole request body and the whole response, measured from when the request handler starts. They also apply while `body_idle_timeout` is on.
  - **HTTP/2:** at most `max_concurrent_streams` (100) in-flight requests per client connection.
  - **Upstream concurrency:** at most `max_upstream_connections` (1024) concurrent requests to the upstream per listener. WebSockets and streams count for their whole lifetime. A request that cannot get a slot within `upstream_response_header_timeout` gets `503`.
  - **Slow upstream:** an upstream that does not start responding within `upstream_response_header_timeout` (60s) produces `504`.
  - **Note:** `max_connections` limits client connections only. Worst-case upstream concurrency is `min(max_upstream_connections, max_connections x max_concurrent_streams)`.
- Upstream failures return `502 Bad Gateway` (or `504` on timeout, `503` when the upstream connection limit is reached) with an empty body, and are logged and counted in `pqproxy_upstream_errors_total`. With HSTS enabled, the header is also sent on these proxy-generated responses.

### TCP mode

- TLS termination followed by a raw bidirectional byte stream to `host:port`.
- **Half-close:** a clean end of stream from either side is propagated (TLS `close_notify` to the client, TCP FIN to the upstream). From the TLS client, only a `close_notify` counts as a clean end. The other direction may keep sending, but only while data keeps moving. After `min(idle_timeout, 60s)` of silence, counted from the half-close, both sides are aborted.
- **Aborts are not clean ends.** These end a stream abortively on both sides:
  - an error (reset, failed write);
  - a client that stops sending without a TLS `close_notify` (crash, kill, bare TCP FIN);
  - an upstream dial failure or a failed PROXY header write;
  - the idle timeout or the half-close linger;
  - a connection refused because shutdown has begun, including handshakes still in progress;
  - the shutdown deadline.

  Abortive means no TLS `close_notify` and a TCP reset, so neither peer can mistake a truncated stream for a complete one.
- **Idle timeout:** the stream is closed after `idle_timeout` (default 10m) with no data in either direction. Set `"0s"` to disable it for protocols with long-lived idle connections, such as pooled database connections. Even with it disabled, a single blocked write is bounded at 60s, so a peer that stops reading cannot hold a stream forever.
- Optional PROXY protocol v1 header (`PROXY TCP4|TCP6 src dst sport dport`) to the upstream, **off by default**. Only enable it if the upstream expects it; otherwise the header will be parsed as protocol data.

## Configuration reference

Durations are strings such as `"10s"` or `"2m"`. Decoding is strict: unknown fields, duplicate keys and any key that is not exactly as documented (lowercase ASCII letters, digits and `_`) are all rejected. All problems are reported at once, with the listener named in each message.

For fields marked "`0` disables", leaving the field out applies the default, and an explicit `"0s"` (or `0`) turns the bound off.

| Field | Default | Description |
|---|---|---|
| `log.level` | `info` | `debug`, `info`, `warn`, `error` |
| `log.format` | `text` | `text` or `json` |
| `admin.listen` | `127.0.0.1:9090` | Admin listener for `/healthz`, `/readyz`, `/metrics`. Never served on a public listener. Warns if not loopback. |
| `admin.disabled` | `false` | Turn the admin listener off |
| `shutdown_timeout` | `30s` | How long to drain connections on SIGTERM before force-closing |
| `cert_reload_interval` | `30s` | How often certificate files are checked for changes (min `1s`) |
| `listeners[].name` | `listener-N` | Unique name, used in logs and metric labels (`[A-Za-z0-9_.-]`, max 64) |
| `listeners[].mode` | required | `http` or `tcp` |
| `listeners[].listen` | required | `host:port` (host must be an IP or empty) |
| `listeners[].upstream` | required | `http(s)://host:port[/prefix]` (http mode) or `host:port` (tcp mode) |
| `listeners[].max_connections` | `10000` | Max concurrent client connections, including ones in the handshake. Beyond this, new connections wait in the kernel backlog. |
| `listeners[].handshake_timeout` | `10s` | Max time for the TLS handshake (100ms to 5m) |
| `tls.certificates[]` | required | `{"cert_file", "key_file"}` PEM pairs. Selected by SNI; the first is the default. Hot-reloaded. |
| `tls.min_version` | `"1.3"` | `"1.3"` or `"1.2"` (1.2 clients are **not** post-quantum) |
| `tls.pq_mode` | `"prefer"` | `"prefer"` or `"require"` |
| `tls.client_ca_file` | none | If set, clients must present a certificate signed by this CA (mutual TLS) |
| `upstream_tls.ca_file` | system roots | CA bundle to verify an `https://` upstream |
| `upstream_tls.server_name` | upstream host | Name to verify on the upstream certificate (and SNI) |
| `upstream_tls.insecure_skip_verify` | `false` | Disables upstream certificate verification. Logged as a warning at startup. Avoid. |
| `http.preserve_host` | `false` | Forward the client's `Host` header instead of the upstream host |
| `http.read_header_timeout` | `10s` | Time allowed to read request headers (slowloris protection) |
| `http.idle_timeout` | `120s` | Keep-alive idle timeout |
| `http.read_timeout` | `0` (off) | Optional hard cap on reading a whole request, body included (enforced together with `body_idle_timeout`). Breaks long uploads if set. |
| `http.write_timeout` | `0` (off) | Optional hard cap on writing a whole response (enforced together with `body_idle_timeout`). Breaks long downloads and streams if set. Does not apply to WebSockets after `101`. |
| `http.body_idle_timeout` | `60s` | Max time a single request-body read or response write may make no progress; also bounds writes to the upstream and every write on a WebSocket after `101` (slow-body / slow-reader protection). `0` disables. Min `100ms`. |
| `http.upstream_response_header_timeout` | `60s` | Max time to wait for the upstream to start responding (`504`), and for a free upstream slot (`503`). Raise it for long-poll apps that delay headers. `0` disables. |
| `http.max_upstream_connections` | `1024` | Max concurrent requests (and connections) to the upstream for this listener. WebSockets count while open. `0` = unlimited. |
| `http.max_concurrent_streams` | `100` | Max in-flight requests per HTTP/2 client connection (1 to 1000) |
| `http.allowed_upgrades` | `["websocket"]` | Protocols clients may switch to with `Upgrade`. `[]` disables upgrades. `h2c` is refused. |
| `http.max_header_bytes` | `65536` | Max request header size |
| `http.hsts.enabled` | `false` | Add `Strict-Transport-Security` to all responses, including proxy-generated errors and final responses after a relayed `1xx` (103, 100 Continue) |
| `http.hsts.max_age` | `8760h` | HSTS max-age when enabled. Must be a whole number of seconds. `"0s"` sends `max-age=0`, which tells browsers to forget a previously sent policy (use this to roll HSTS back; `enabled: false` only stops sending the header). |
| `http.hsts.include_subdomains` | `false` | Add `includeSubDomains` |
| `tcp.proxy_protocol` | `false` | Send a PROXY protocol v1 header to the upstream |
| `tcp.dial_timeout` | `10s` | Upstream connect timeout |
| `tcp.idle_timeout` | `10m` | Close the stream after this long with no traffic in either direction. `0` disables (a warning is logged). Min `100ms`. |

See [`examples/pqproxy.json`](examples/pqproxy.json) for a complete example with both modes.

### Quick-start flags

`-listen`, `-upstream`, `-mode http|tcp`, `-cert`, `-key`, `-selfsigned`, `-pq-mode`, `-min-tls`, `-client-ca`, `-proxy-protocol`, `-preserve-host`, `-admin addr|off`, `-log-format`, `-log-level`. These flags create a single listener named `default`. They cannot be combined with `-config`.

## Observability

Admin endpoints (separate listener, unauthenticated, loopback by default):

- `GET /healthz`: `200` while the process is running.
- `GET /readyz`: `200` when all listeners are serving, `503` once shutdown has begun.
- `GET /metrics`: Prometheus text format.

| Metric | Type | Labels |
|---|---|---|
| `pqproxy_tls_handshakes_total` | counter | `listener`, `group`, `pq` |
| `pqproxy_tls_handshake_failures_total` | counter | `listener`, `reason` (`timeout`, `eof`, `version`, `no_shared_group`, `certificate`, `pq_required`, `shutdown`, `error`) |
| `pqproxy_active_connections` | gauge | `listener` |
| `pqproxy_upstream_errors_total` | counter | `listener` |
| `pqproxy_cert_reloads_total` | counter | `listener`, `result` (every attempt, including automatic retries of a failed reload) |
| `pqproxy_ready` | gauge | |
| `pqproxy_build_info` | gauge | `version`, `go_version` |

Client-controlled values in logs (SNI, request paths, certificate subjects) are length-limited and stripped of control characters.

## Certificates

- PEM certificate chain and private key (RSA, ECDSA or Ed25519, as supported by `crypto/tls`). Multiple pairs are selected by SNI and signature-algorithm support. The first pair is the fallback.
- **Hot reload**: on `SIGHUP`, and whenever a file's modification time or size changes (checked every `cert_reload_interval`). A reload replaces the whole set or nothing. If any new file is missing, unreadable, unparsable or has a mismatched key, the previous certificates keep serving and an error is logged and counted. A failed reload is **retried every `cert_reload_interval`** until it succeeds, even if the files do not change again. This covers cases such as permissions fixed with `chmod`/`chown` after the copy, and transient I/O errors. A repeated identical error from these automatic retries is logged once per failure episode. An explicit reload (SIGHUP) always logs its result. The world-readable-key warning appears only when a certificate set is accepted, not on every failing retry. This works with ACME clients and with Kubernetes Secret volume updates.
- `pqproxy check` prints warnings for certificates that are expired, not yet valid or expire within 14 days, and for world-readable key files. It exits `1` if any certificate has expired.
- Changes to `client_ca_file` and `upstream_tls.ca_file` require a restart.
- `-selfsigned` generates an in-memory ECDSA P-256 certificate for `localhost`, `127.0.0.1` and `::1`, valid for 7 days, and logs a loud warning. It is for trials only.

## Deployment patterns

### Sidecar (Docker Compose)

See [`docker-compose.example.yml`](docker-compose.example.yml). The legacy app sits on an internal network with no published ports. Only pqproxy is reachable, and it forwards to `http://legacy-app:80`.

### Edge / VM (systemd)

See [`deploy/systemd/pqproxy.service`](deploy/systemd/pqproxy.service) for the install steps.

- **Edit the example config before enabling the unit.** It also defines a tcp listener, `legacy-db`, that needs its own certificate, key and client CA; remove it if you don't use it.
- Run `pqproxy check -config /etc/pqproxy/pqproxy.json` before enabling, as the group `pqproxy`, so the file-permission check matches what the service sees.

- The unit runs as a dynamic unprivileged user with only `CAP_NET_BIND_SERVICE`, a read-only filesystem and a syscall filter.
- It reads `/etc/pqproxy` through the static group `pqproxy`. The config directory, config file, certificates and keys must be `root:pqproxy` with mode `0750`/`0640`, and must not be world-readable.
- `systemctl reload pqproxy` sends SIGHUP.
- `pqproxy check` runs before every start, so an invalid config or an expired certificate prevents the start.

### Kubernetes sidecar

```yaml
spec:
  containers:
    - name: app
      image: registry.example/legacy-app:1.0
      # listens on 127.0.0.1:8080 inside the pod; no Service port for it
    - name: pqproxy
      image: registry.example/pqproxy:0.1.0
      args: ["-config", "/etc/pqproxy/pqproxy.json"]
      ports:
        - { name: https, containerPort: 8443 }
      readinessProbe:
        httpGet: { path: /readyz, port: 9090 }   # requires admin.listen "0.0.0.0:9090" (see note)
      livenessProbe:
        httpGet: { path: /healthz, port: 9090 }
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532        # the image's numeric non-root user
        runAsGroup: 65532
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities: { drop: ["ALL"] }
      volumeMounts:
        - { name: pqproxy-config, mountPath: /etc/pqproxy, readOnly: true }
        - { name: tls, mountPath: /etc/pqproxy/tls, readOnly: true }   # e.g. a cert-manager Secret
  terminationGracePeriodSeconds: 45   # > shutdown_timeout
  volumes:
    - { name: pqproxy-config, configMap: { name: pqproxy-config } }
    - { name: tls, secret: { secretName: app-tls } }
```

The pod's Service should target only the `https` port. Kubelet probes come from the node, so they need `admin.listen` on `0.0.0.0:9090`. pqproxy warns about that, so restrict access to port 9090 with a NetworkPolicy, or keep admin on loopback and use a `tcpSocket` probe on 8443 instead.

### Binding port 443 as non-root

pqproxy never needs root. Pick one:

- Container port mapping: listen on `:8443` and publish `443:8443`.
- systemd: `AmbientCapabilities=CAP_NET_BIND_SERVICE` (as in the provided unit).
- File capability: `sudo setcap 'cap_net_bind_service=+ep' /usr/local/bin/pqproxy`.
- Host-wide: `sysctl net.ipv4.ip_unprivileged_port_start=443`.

## Client compatibility

Hybrid ML-KEM support is negotiated per client. Recent versions of these clients offer X25519MLKEM768 by default:

- Chromium-based browsers (Chrome and Edge 131+) and Firefox (132+).
- OpenSSL 3.5+ (and anything linked against it, such as curl).
- Go 1.24+ `crypto/tls`.
- Other stacks are adding support (BoringSSL, AWS-LC, rustls, recent Apple platforms).

Older OpenSSL, older Go, most Java runtimes, and many embedded or legacy clients do not offer it yet. In `prefer` mode they connect with X25519 or P-256 and show up as `pq="false"` in metrics. In `require` mode they are refused. Check your own client mix in the metrics before switching to `require`.

Some middleboxes mishandle the larger ClientHello (about 1.2 KB of extra key share). This is a client and network issue, not something the server can fix, but be aware of it when troubleshooting.

## Limitations (read these)

- **Only key exchange is post-quantum.** Certificates and handshake signatures are still classical (RSA or ECDSA). That protects against harvest-now-decrypt-later, but not against a future attacker who can forge signatures in real time. PQ certificates (for example ML-DSA) are not yet available in the WebPKI.
- **The upstream hop is whatever the upstream speaks.** Traffic from pqproxy to the app is plain HTTP or TCP, or classical TLS for `https://` upstreams. Keep it on localhost, inside the pod, or on a trusted private network.
- TLS 1.2 connections (only possible with `min_version: "1.2"`) are never post-quantum.
- pqproxy discards incoming forwarding headers and does **not** accept PROXY protocol on its listeners. If it sits behind another proxy or load balancer, the client address it sees, and passes on via `X-Forwarded-For` or `tcp.proxy_protocol`, is that proxy's address. The original client IP cannot be recovered.
  - Do not enable PROXY protocol on a load balancer in front of pqproxy: every handshake would fail.
  - Instead, terminate at pqproxy directly, or use a pass-through L4 load balancer that preserves the source IP (DSR or transparent mode).
- No HTTP/2 to the upstream. No WebSockets over HTTP/2 (RFC 8441); browsers fall back to HTTP/1.1 for WebSockets.
- On HTTP/1, if the upstream starts a long, streaming response while the client is still sending its request body, and the client then stops sending, the response can be cut off once `body_idle_timeout` expires. Short early replies such as `401` or `413` are delivered in full.
- No access log, rate limiting, ACME, OCSP stapling or load balancing across multiple upstreams. Keep it small and put those in a dedicated component if you need them.
- Session resumption uses in-memory ticket keys, so tickets do not survive a restart and are not shared between replicas.

## Development

```sh
make check      # gofmt check, go vet, go test -race
make build
# without a local Go toolchain:
make docker-check docker-build
```

## Security

See [SECURITY.md](SECURITY.md) for how to report vulnerabilities.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
