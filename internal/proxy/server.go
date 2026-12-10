// Package proxy implements the pqproxy listeners (http and tcp modes), the
// TLS policy, the admin endpoints and lifecycle management.
package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/certs"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/metrics"
)

// SelfSignedHosts are the names in the -selfsigned development certificate.
var SelfSignedHosts = []string{"localhost", "127.0.0.1", "::1"}

// Server owns all listeners, the admin endpoint and certificate reloading.
type Server struct {
	cfg     *config.Config
	logger  *slog.Logger
	metrics *Metrics

	listeners []*listenerRuntime
	admin     *http.Server
	adminLn   net.Listener
	ready     atomic.Bool

	startOnce sync.Once
	started   atomic.Bool
	serveWG   sync.WaitGroup
	serveErr  chan error

	watchCancel context.CancelFunc
	watchWG     sync.WaitGroup
}

type listenerRuntime struct {
	cfg       *config.Listener
	store     *certs.Store
	tlsConfig *tls.Config
	requirePQ bool
	handler   http.Handler    // http mode
	transport *http.Transport // http mode

	ln  *tlsListener
	run interface {
		Serve() error
		Shutdown(context.Context)
	}
}

// New builds a server from a validated configuration: it loads certificates
// and CA files and prepares TLS configurations, but does not bind any
// socket. It is also used by "pqproxy check".
func New(cfg *config.Config, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &Server{cfg: cfg, logger: logger, metrics: NewMetrics()}

	needPQ := false
	for i := range cfg.Listeners {
		if cfg.Listeners[i].TLS.PQMode == config.PQRequire {
			needPQ = true
		}
	}
	if err := SelfTestPQ(); err != nil {
		if needPQ {
			return nil, fmt.Errorf("pq_mode \"require\" is configured but %w", err)
		}
		logger.Warn("post-quantum key exchange is NOT available in this runtime; clients will use classical key exchange", "error", err)
	}

	for i := range cfg.Listeners {
		l := &cfg.Listeners[i]
		rt, err := s.buildListener(l)
		if err != nil {
			return nil, fmt.Errorf("listener %s: %w", l.Name, err)
		}
		s.listeners = append(s.listeners, rt)
	}
	return s, nil
}

func (s *Server) buildListener(l *config.Listener) (*listenerRuntime, error) {
	rt := &listenerRuntime{cfg: l}

	if l.TLS.SelfSignedDev {
		cert, err := certs.SelfSigned(SelfSignedHosts, 7*24*time.Hour)
		if err != nil {
			return nil, fmt.Errorf("generating self-signed certificate: %w", err)
		}
		rt.store = certs.NewStatic(l.Name, cert)
	} else {
		pairs := make([]certs.Pair, len(l.TLS.Certificates))
		for i, p := range l.TLS.Certificates {
			pairs[i] = certs.Pair{CertFile: p.CertFile, KeyFile: p.KeyFile}
		}
		store, err := certs.NewStore(l.Name, pairs, s.logger)
		if err != nil {
			return nil, err
		}
		name := l.Name
		store.OnReload = func(err error) {
			if err != nil {
				s.metrics.CertReloads.Inc(name, "failure")
			} else {
				s.metrics.CertReloads.Inc(name, "success")
			}
		}
		rt.store = store
	}

	var clientCAs *x509.CertPool
	if l.TLS.ClientCAFile != "" {
		pool, err := loadCertPool(l.TLS.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("tls.client_ca_file: %w", err)
		}
		clientCAs = pool
	}
	rt.tlsConfig = buildServerTLS(l, rt.store, clientCAs)
	rt.requirePQ = l.TLS.PQMode == config.PQRequire

	if l.Mode == config.ModeHTTP {
		target, err := url.Parse(l.Upstream)
		if err != nil {
			return nil, fmt.Errorf("upstream: %w", err)
		}
		upTLS, err := buildUpstreamTLS(l.UpstreamTLS)
		if err != nil {
			return nil, err
		}
		rt.transport = newUpstreamTransport(upTLS, l.HTTP)
		rt.handler = newHTTPHandler(l, target, rt.transport, s.logger, s.metrics)
	}
	return rt, nil
}

// CertificateIssues reports problems with the loaded certificates of all
// listeners and whether any certificate has expired.
func (s *Server) CertificateIssues() (issues []string, expired bool) {
	for _, rt := range s.listeners {
		if rt.cfg.TLS.SelfSignedDev {
			continue
		}
		is, exp := rt.store.Issues()
		issues = append(issues, is...)
		expired = expired || exp
	}
	return issues, expired
}

// Metrics returns the server's metrics.
func (s *Server) Metrics() *Metrics { return s.metrics }

// Start binds all sockets and begins serving. It returns an error if any
// listener cannot be bound; already bound sockets are closed in that case.
func (s *Server) Start() error {
	var err error
	s.startOnce.Do(func() { err = s.start() })
	return err
}

func (s *Server) start() error {
	var bound []net.Listener
	fail := func(err error) error {
		for _, b := range bound {
			_ = b.Close()
		}
		return err
	}
	raws := make([]net.Listener, len(s.listeners))
	for i, rt := range s.listeners {
		raw, err := net.Listen("tcp", rt.cfg.Listen)
		if err != nil {
			return fail(fmt.Errorf("listener %s: %w", rt.cfg.Name, err))
		}
		bound = append(bound, raw)
		raws[i] = raw
	}
	if !s.cfg.Admin.Disabled {
		aln, err := net.Listen("tcp", s.cfg.Admin.Listen)
		if err != nil {
			return fail(fmt.Errorf("admin listener: %w", err))
		}
		s.adminLn = aln
		s.admin = &http.Server{
			Handler:           s.adminHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    8 << 10,
			ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelDebug),
		}
	}

	s.serveErr = make(chan error, len(s.listeners)+1)
	for i, rt := range s.listeners {
		l := rt.cfg
		rt.ln = newTLSListener(l.Name, raws[i], rt.tlsConfig, l.HandshakeTimeout.D(), l.MaxConnections,
			rt.requirePQ, s.logger, s.metrics)
		if l.Mode == config.ModeHTTP {
			rt.run = newHTTPServer(l, rt.ln, rt.handler, s.logger)
		} else {
			rt.run = newTCPServer(l, rt.ln, s.logger, s.metrics)
		}
		s.serveWG.Add(1)
		go func(rt *listenerRuntime) {
			defer s.serveWG.Done()
			if err := rt.run.Serve(); err != nil {
				s.serveErr <- fmt.Errorf("listener %s: %w", rt.cfg.Name, err)
			}
		}(rt)
		attrs := []any{"listener", l.Name, "mode", l.Mode, "addr", rt.ln.Addr().String(),
			"upstream", l.Upstream, "pq_mode", l.TLS.PQMode, "min_tls", l.TLS.MinVersion,
			"mtls", l.TLS.ClientCAFile != "", "max_connections", l.MaxConnections}
		if l.Mode == config.ModeTCP {
			attrs = append(attrs, "proxy_protocol", l.TCP.ProxyProtocol)
		}
		s.logger.Info("listener started", attrs...)
		if !l.TLS.SelfSignedDev {
			rt.store.LogCertificates()
		}
	}
	if s.admin != nil {
		s.serveWG.Add(1)
		go func() {
			defer s.serveWG.Done()
			if err := s.admin.Serve(s.adminLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.serveErr <- fmt.Errorf("admin listener: %w", err)
			}
		}()
		s.logger.Info("admin listener started", "addr", s.adminLn.Addr().String(),
			"endpoints", "/healthz /readyz /metrics")
	}

	ctx, cancel := context.WithCancel(context.Background())
	s.watchCancel = cancel
	for _, rt := range s.listeners {
		if rt.cfg.TLS.SelfSignedDev {
			continue
		}
		s.watchWG.Add(1)
		go func(st *certs.Store) {
			defer s.watchWG.Done()
			st.Watch(ctx, s.cfg.CertReloadInterval.D())
		}(rt.store)
	}

	s.started.Store(true)
	s.ready.Store(true)
	s.metrics.Ready.Set(1)
	return nil
}

// ListenerAddr returns the bound address of the named listener (useful with
// port 0), or nil.
func (s *Server) ListenerAddr(name string) net.Addr {
	for _, rt := range s.listeners {
		if rt.cfg.Name == name && rt.ln != nil {
			return rt.ln.Addr()
		}
	}
	return nil
}

// AdminAddr returns the bound admin address, or nil when disabled.
func (s *Server) AdminAddr() net.Addr {
	if s.adminLn == nil {
		return nil
	}
	return s.adminLn.Addr()
}

// ReloadCertificates reloads all file-based certificates now (SIGHUP).
func (s *Server) ReloadCertificates() {
	for _, rt := range s.listeners {
		if rt.cfg.TLS.SelfSignedDev {
			continue
		}
		_ = rt.store.Reload() // failures are logged and counted
	}
}

// Errors delivers fatal serve errors.
func (s *Server) Errors() <-chan error { return s.serveErr }

// Shutdown marks the server not ready, stops accepting on all listeners and
// drains open connections until ctx expires, after which they are closed.
func (s *Server) Shutdown(ctx context.Context) {
	if !s.started.Load() {
		return
	}
	s.ready.Store(false)
	s.metrics.Ready.Set(0)
	s.logger.Info("shutting down: draining connections")
	if s.watchCancel != nil {
		s.watchCancel()
	}
	var wg sync.WaitGroup
	for _, rt := range s.listeners {
		wg.Add(1)
		go func(rt *listenerRuntime) {
			defer wg.Done()
			rt.run.Shutdown(ctx)
			if rt.transport != nil {
				rt.transport.CloseIdleConnections()
			}
		}(rt)
	}
	wg.Wait()
	if s.admin != nil {
		actx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.admin.Shutdown(actx)
		cancel()
	}
	s.watchWG.Wait()
	s.serveWG.Wait()
	s.logger.Info("shutdown complete")
}

func (s *Server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if !s.ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("not ready\n"))
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", metrics.ContentType)
		_ = s.metrics.Registry.WriteText(w)
	})
	return mux
}
