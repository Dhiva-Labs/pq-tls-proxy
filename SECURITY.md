# Security Policy

pqproxy is security software: it terminates TLS for applications that cannot do it themselves. We take reports seriously and appreciate responsible disclosure.

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** (`https://github.com/Dhiva-Labs/pq-tls-proxy/security/advisories/new`).

Please include:

- the affected version (`pqproxy version`) and Go version, if built from source,
- the configuration involved (with secrets and hostnames removed),
- steps to reproduce, and the impact you observed or expect.

What to expect:

- acknowledgement within 3 business days,
- an initial assessment within 10 business days,
- a fix or mitigation and a coordinated disclosure date agreed with you; we aim to release fixes for high-severity issues within 30 days,
- credit in the advisory and changelog if you would like it.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (latest release) | Yes |
| older | No |

While the project is pre-1.0, only the latest minor release receives security fixes. Releases are built with a current, supported Go toolchain. Many fixes to TLS and HTTP handling come from Go itself, so rebuilding with the latest Go patch release is part of every security update.

## Scope

In scope: anything in this repository. That includes the TLS policy (for example, a way to bypass `pq_mode: "require"`), request handling and header processing, certificate loading and reload, the admin endpoint, resource exhaustion, and the provided deployment files.

Out of scope: vulnerabilities in Go's standard library (report those to the Go security team, https://go.dev/security/policy), in upstream applications, or in configurations that the documentation explicitly warns against (for example `upstream_tls.insecure_skip_verify`, or exposing the admin listener publicly).

## Design notes for reviewers

- No hand-written cryptography. All TLS is Go's `crypto/tls`.
- No third-party Go dependencies.
- Known limitations (classical certificates and signatures; the upstream hop is not post-quantum) are listed in the README.
