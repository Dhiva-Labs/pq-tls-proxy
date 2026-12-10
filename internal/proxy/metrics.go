package proxy

import (
	"runtime"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/metrics"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/version"
)

// Metrics are the counters and gauges exported on the admin /metrics
// endpoint.
type Metrics struct {
	Registry          *metrics.Registry
	Handshakes        *metrics.CounterVec // listener, group, pq
	HandshakeFailures *metrics.CounterVec // listener, reason
	ActiveConnections *metrics.GaugeVec   // listener
	UpstreamErrors    *metrics.CounterVec // listener
	CertReloads       *metrics.CounterVec // listener, result
	Ready             *metrics.GaugeVec
}

// NewMetrics registers all pqproxy metrics in a new registry.
func NewMetrics() *Metrics {
	r := metrics.NewRegistry()
	m := &Metrics{
		Registry: r,
		Handshakes: r.Counter("pqproxy_tls_handshakes_total",
			"Completed client TLS handshakes by negotiated key exchange group and whether it is post-quantum.",
			"listener", "group", "pq"),
		HandshakeFailures: r.Counter("pqproxy_tls_handshake_failures_total",
			"Failed or rejected client TLS handshakes by reason.",
			"listener", "reason"),
		ActiveConnections: r.Gauge("pqproxy_active_connections",
			"Open client TCP connections, including those still in the TLS handshake.",
			"listener"),
		UpstreamErrors: r.Counter("pqproxy_upstream_errors_total",
			"Errors connecting to or proxying to the upstream.",
			"listener"),
		CertReloads: r.Counter("pqproxy_cert_reloads_total",
			"Certificate reload attempts by result.",
			"listener", "result"),
		Ready: r.Gauge("pqproxy_ready",
			"1 when all listeners are serving and the process is not shutting down."),
	}
	r.Gauge("pqproxy_build_info", "Build information.", "version", "go_version").
		Set(1, version.String(), runtime.Version())
	return m
}
