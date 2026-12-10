package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/certs"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

// Key exchange group lists. crypto/tls ignores the order of
// Config.CurvePreferences and applies its own internal preference, which
// always selects a post-quantum hybrid group when the client supports one
// (using a HelloRetryRequest if needed). The order below documents intent.
var (
	preferCurves  = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}
	requireCurves = []tls.CurveID{tls.X25519MLKEM768}
)

// tls12CipherSuites are the TLS 1.2 suites enabled when min_version is 1.2:
// ECDHE key exchange with AEAD ciphers only. TLS 1.3 suites are not
// configurable in crypto/tls and are all AEAD.
var tls12CipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// IsPostQuantum reports whether a negotiated key exchange group is a hybrid
// post-quantum group.
func IsPostQuantum(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768:
		return true
	}
	return false
}

// GroupName returns a stable name for a key exchange group, used in logs and
// as a metric label.
func GroupName(id tls.CurveID) string {
	if id == 0 {
		return "none"
	}
	return id.String()
}

// buildServerTLS returns the client-facing tls.Config for a listener.
func buildServerTLS(l *config.Listener, store *certs.Store, clientCAs *x509.CertPool) *tls.Config {
	cfg := &tls.Config{
		MinVersion:     tls.VersionTLS13,
		GetCertificate: store.GetCertificate,
	}
	if l.TLS.MinVersion == config.TLS12 {
		cfg.MinVersion = tls.VersionTLS12
		cfg.CipherSuites = tls12CipherSuites
	}
	if l.TLS.PQMode == config.PQRequire {
		// Offering only the hybrid group means a client that does not
		// support it fails during the handshake with a handshake_failure
		// alert; it never reaches the upstream. The listener additionally
		// checks the negotiated group after every handshake.
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = requireCurves
	} else {
		cfg.CurvePreferences = preferCurves
	}
	if l.Mode == config.ModeHTTP {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	if clientCAs != nil {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = clientCAs
	}
	return cfg
}

// buildUpstreamTLS returns the tls.Config used to connect to an https://
// upstream.
func buildUpstreamTLS(u *config.UpstreamTLS) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if u == nil {
		return cfg, nil
	}
	if u.CAFile != "" {
		pool, err := loadCertPool(u.CAFile)
		if err != nil {
			return nil, fmt.Errorf("upstream_tls.ca_file: %w", err)
		}
		cfg.RootCAs = pool
	}
	cfg.ServerName = u.ServerName
	cfg.InsecureSkipVerify = u.InsecureSkipVerify // explicit opt-in, warned about at startup
	return cfg, nil
}

func loadCertPool(path string) (*x509.CertPool, error) {
	data, err := certs.ReadLimited(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("%s: no PEM certificates found", path)
	}
	return pool, nil
}

// SelfTestPQ performs an in-memory TLS 1.3 handshake restricted to the hybrid
// group and confirms that crypto/tls negotiated it. It detects runtimes where
// post-quantum key exchange is unavailable (for example GODEBUG=tlsmlkem=0).
func SelfTestPQ() error {
	cert, err := certs.SelfSigned([]string{"pqproxy.selftest.invalid"}, time.Hour)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Leaf)
	srvCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: requireCurves,
		// No post-handshake ticket writes on the synchronous pipe.
		SessionTicketsDisabled: true,
	}
	cliCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		RootCAs:          roots,
		ServerName:       "pqproxy.selftest.invalid",
		CurvePreferences: requireCurves,
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	deadline := time.Now().Add(10 * time.Second)
	_ = a.SetDeadline(deadline)
	_ = b.SetDeadline(deadline)
	srv := tls.Server(a, srvCfg)
	errc := make(chan error, 1)
	go func() { errc <- srv.Handshake() }()
	cli := tls.Client(b, cliCfg)
	cerr := cli.Handshake()
	if cerr != nil {
		_ = b.Close() // unblock the server side
		<-errc
		return fmt.Errorf("post-quantum self-test handshake failed: %w", cerr)
	}
	if serr := <-errc; serr != nil {
		return fmt.Errorf("post-quantum self-test handshake failed: %w", serr)
	}
	if got := srv.ConnectionState().CurveID; !IsPostQuantum(got) {
		return fmt.Errorf("post-quantum self-test negotiated %s instead of a hybrid group", GroupName(got))
	}
	return nil
}
