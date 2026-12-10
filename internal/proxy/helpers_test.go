package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

// testCA is a throwaway certificate authority for tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
	pem  []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool,
		pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

var serialCounter atomic.Int64

// issue returns PEM cert and key for a leaf signed by the CA.
func (ca *testCA) issue(t *testing.T, cn string, names []string, client bool) (certPEM, keyPEM []byte, serial *big.Int) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial = big.NewInt(100 + serialCounter.Add(1))
	eku := x509.ExtKeyUsageServerAuth
	if client {
		eku = x509.ExtKeyUsageClientAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), serial
}

// writePair writes a leaf cert/key into dir and returns the config pair.
func writePair(t *testing.T, dir, base string, certPEM, keyPEM []byte) config.CertPair {
	t.Helper()
	cp := config.CertPair{CertFile: filepath.Join(dir, base+".crt"), KeyFile: filepath.Join(dir, base+".key")}
	if err := os.WriteFile(cp.CertFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cp.KeyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return cp
}

// testLogger returns a logger that writes to the test log when -v is set.
func testLogger(t *testing.T) *slog.Logger {
	if testing.Verbose() {
		return slog.New(slog.NewTextHandler(tWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.DiscardHandler)
}

type tWriter struct{ t *testing.T }

func (w tWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

// fixture is a running proxy with a CA-signed certificate for localhost.
type fixture struct {
	t      *testing.T
	ca     *testCA
	srv    *Server
	cfg    *config.Config
	dir    string
	pair   config.CertPair
	serial *big.Int
}

// httpListener returns a default http-mode listener config pointing at
// upstream.
func httpListener(upstream string) config.Listener {
	return config.Listener{Name: "web", Mode: config.ModeHTTP, Listen: "127.0.0.1:0", Upstream: upstream}
}

func tcpListener(upstream string) config.Listener {
	return config.Listener{Name: "raw", Mode: config.ModeTCP, Listen: "127.0.0.1:0", Upstream: upstream}
}

// startFixture fills in certificates for each listener, validates the config
// and starts the server.
func startFixture(t *testing.T, listeners ...config.Listener) *fixture {
	t.Helper()
	return startFixtureCfg(t, &config.Config{Listeners: listeners})
}

func startFixtureCfg(t *testing.T, cfg *config.Config) *fixture {
	t.Helper()
	return startFixtureCfgLogger(t, cfg, testLogger(t))
}

func startFixtureCfgLogger(t *testing.T, cfg *config.Config, logger *slog.Logger) *fixture {
	t.Helper()
	f := &fixture{t: t, ca: newTestCA(t, "pqproxy test CA"), dir: t.TempDir(), cfg: cfg}
	certPEM, keyPEM, serial := f.ca.issue(t, "localhost", []string{"localhost", "127.0.0.1"}, false)
	f.pair = writePair(t, f.dir, "server", certPEM, keyPEM)
	f.serial = serial
	if cfg.Admin.Listen == "" && !cfg.Admin.Disabled {
		cfg.Admin.Listen = "127.0.0.1:0"
	}
	for i := range cfg.Listeners {
		if len(cfg.Listeners[i].TLS.Certificates) == 0 && !cfg.Listeners[i].TLS.SelfSignedDev {
			cfg.Listeners[i].TLS.Certificates = []config.CertPair{f.pair}
		}
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("config: %v", err)
	}
	srv, err := New(cfg, logger)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	f.srv = srv
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	return f
}

func (f *fixture) addr(name string) string {
	a := f.srv.ListenerAddr(name)
	if a == nil {
		f.t.Fatalf("no listener %q", name)
	}
	return a.String()
}

// clientTLS returns a client config trusting the fixture CA.
func (f *fixture) clientTLS(curves ...tls.CurveID) *tls.Config {
	return &tls.Config{
		RootCAs:          f.ca.pool,
		ServerName:       "localhost",
		CurvePreferences: curves,
		MinVersion:       tls.VersionTLS12,
	}
}

func (f *fixture) httpClient(tc *tls.Config, h2 bool) *http.Client {
	tr := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: h2, DisableKeepAlives: true}
	f.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func (f *fixture) metricsText() string {
	f.t.Helper()
	resp, err := http.Get("http://" + f.srv.AdminAddr().String() + "/metrics")
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// eventually polls cond until it returns true or the timeout expires.
func eventually(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// deadAddr returns a loopback address that refuses connections and that no
// listener can be given while the test runs: the port is held by a bound
// socket that never listens. (Closing a :0 listener and reusing its address
// lets the fixture's own 127.0.0.1:0 listeners take the port.)
func deadAddr(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("127.0.0.1:%d", sa.(*syscall.SockaddrInet4).Port)
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
