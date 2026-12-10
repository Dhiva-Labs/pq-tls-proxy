// Package certs loads TLS certificates from PEM files, selects them by SNI
// and reloads them without downtime.
//
// A reload is all-or-nothing: every configured pair must load and validate,
// otherwise the previously loaded set keeps serving and an error is returned.
package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// MaxPEMFileSize bounds how much of a certificate or key file is read.
const MaxPEMFileSize = 1 << 20

// Pair names a PEM certificate chain file and its private key file.
type Pair struct {
	CertFile string
	KeyFile  string
}

// Store serves certificates to crypto/tls via GetCertificate.
type Store struct {
	name   string
	pairs  []Pair
	logger *slog.Logger

	// OnReload, if set, is called after every reload attempt.
	OnReload func(err error)

	current atomic.Pointer[[]*tls.Certificate]

	mu      sync.Mutex // serializes reloads
	stamps  []stamp    // file stamps of the currently served certificates
	lastErr string     // error of the previous failed attempt ("" = none)
}

type stamp struct {
	modTime time.Time
	size    int64
	ok      bool
}

// NewStore loads all pairs. The initial load must succeed.
func NewStore(name string, pairs []Pair, logger *slog.Logger) (*Store, error) {
	if len(pairs) == 0 {
		return nil, errors.New("certs: no certificate pairs configured")
	}
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &Store{name: name, pairs: append([]Pair(nil), pairs...), logger: logger}
	stamps := s.statAll()
	certs, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	s.current.Store(&certs)
	s.stamps = stamps
	s.warnKeyPermissions()
	return s, nil
}

// NewStatic returns a store that serves fixed certificates and never reloads.
func NewStatic(name string, certs ...tls.Certificate) *Store {
	s := &Store{name: name, logger: slog.New(slog.DiscardHandler)}
	list := make([]*tls.Certificate, len(certs))
	for i := range certs {
		c := certs[i]
		list[i] = &c
	}
	s.current.Store(&list)
	return s
}

// Certificates returns the currently served certificates.
func (s *Store) Certificates() []*tls.Certificate {
	return *s.current.Load()
}

// GetCertificate implements tls.Config.GetCertificate. It returns the first
// certificate that supports the ClientHello (SNI name and signature
// algorithms), falling back to the first configured certificate.
func (s *Store) GetCertificate(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
	certs := *s.current.Load()
	if len(certs) == 0 {
		return nil, errors.New("certs: no certificate available")
	}
	if len(certs) == 1 || chi == nil {
		return certs[0], nil
	}
	for _, c := range certs {
		if chi.SupportsCertificate(c) == nil {
			return c, nil
		}
	}
	return certs[0], nil
}

// Reload unconditionally reloads all pairs. On failure the old certificates
// keep serving.
func (s *Store) Reload() error {
	if len(s.pairs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked(s.statAll(), true)
}

// ReloadIfChanged reloads when any file's modification time or size differs
// from the files currently served. Because the stamps are only committed on
// success, a failed reload is retried on every call until it succeeds, which
// covers causes that do not change the files themselves (permissions fixed
// with chmod/chown afterwards, transient I/O errors). A repeated identical
// error from these automatic retries is logged at debug level only; an
// explicit Reload (SIGHUP) always logs its result.
func (s *Store) ReloadIfChanged() (reloaded bool, err error) {
	if len(s.pairs) == 0 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.statAll()
	changed := false
	for i := range now {
		if now[i] != s.stamps[i] {
			changed = true
			break
		}
	}
	if !changed {
		// The files match the served set again: a later failure is a new
		// episode and must be logged visibly.
		s.lastErr = ""
		return false, nil
	}
	return true, s.reloadLocked(now, false)
}

func (s *Store) reloadLocked(stamps []stamp, explicit bool) error {
	certs, err := s.loadAll()
	if err != nil {
		level := slog.LevelError
		if !explicit && err.Error() == s.lastErr {
			level = slog.LevelDebug
		}
		s.lastErr = err.Error()
		s.logger.Log(context.Background(), level,
			"certificate reload failed; continuing to serve the previous certificates (will retry)",
			"listener", s.name, "error", err)
	} else {
		s.stamps = stamps
		s.lastErr = ""
		s.current.Store(&certs)
		s.logger.Info("certificates reloaded", "listener", s.name, "count", len(certs))
		for _, c := range certs {
			logCert(s.logger, s.name, c.Leaf)
		}
		s.warnKeyPermissions()
	}
	if s.OnReload != nil {
		s.OnReload(err)
	}
	return err
}

// Watch polls the files every interval and reloads on change until ctx is
// done.
func (s *Store) Watch(ctx context.Context, interval time.Duration) {
	if len(s.pairs) == 0 || interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.ReloadIfChanged() // errors are logged by reloadLocked
		}
	}
}

func (s *Store) statAll() []stamp {
	out := make([]stamp, 0, 2*len(s.pairs))
	for _, p := range s.pairs {
		for _, f := range []string{p.CertFile, p.KeyFile} {
			fi, err := os.Stat(f)
			if err != nil {
				out = append(out, stamp{})
				continue
			}
			out = append(out, stamp{modTime: fi.ModTime(), size: fi.Size(), ok: true})
		}
	}
	return out
}

func (s *Store) loadAll() ([]*tls.Certificate, error) {
	certs := make([]*tls.Certificate, 0, len(s.pairs))
	for _, p := range s.pairs {
		c, err := LoadPair(p)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, nil
}

// LoadPair reads and validates one certificate/key pair.
func LoadPair(p Pair) (*tls.Certificate, error) {
	certPEM, err := ReadLimited(p.CertFile)
	if err != nil {
		return nil, fmt.Errorf("certificate %s: %w", p.CertFile, err)
	}
	keyPEM, err := ReadLimited(p.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", p.KeyFile, err)
	}
	c, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("certificate %s / key %s: %w", p.CertFile, p.KeyFile, err)
	}
	if c.Leaf == nil {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("certificate %s: %w", p.CertFile, err)
		}
		c.Leaf = leaf
	}
	return &c, nil
}

// ReadLimited reads a regular file of at most MaxPEMFileSize bytes.
func ReadLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxPEMFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxPEMFileSize {
		return nil, fmt.Errorf("file larger than %d bytes", MaxPEMFileSize)
	}
	return data, nil
}

// LogCertificates logs the subject, names and validity of all served
// certificates and warns about expired or not-yet-valid ones.
func (s *Store) LogCertificates() {
	for _, c := range s.Certificates() {
		logCert(s.logger, s.name, c.Leaf)
	}
}

func logCert(logger *slog.Logger, store string, leaf *x509.Certificate) {
	if leaf == nil {
		return
	}
	now := time.Now()
	attrs := []any{
		"listener", store,
		"subject", leaf.Subject.String(),
		"dns_names", leaf.DNSNames,
		"not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
	}
	switch {
	case now.After(leaf.NotAfter):
		logger.Warn("certificate has EXPIRED", attrs...)
	case now.Before(leaf.NotBefore):
		logger.Warn("certificate is not yet valid", attrs...)
	case leaf.NotAfter.Sub(now) < 14*24*time.Hour:
		logger.Warn("certificate expires in less than 14 days", attrs...)
	default:
		logger.Info("certificate loaded", attrs...)
	}
}

// warnKeyPermissions warns about world-readable key files. It runs only
// after a certificate set was accepted (startup, successful reload), so
// failing retries do not repeat it.
func (s *Store) warnKeyPermissions() {
	for _, p := range s.pairs {
		if fi, err := os.Stat(p.KeyFile); err == nil && fi.Mode().Perm()&0o004 != 0 {
			s.logger.Warn("private key file is world-readable; restrict it with chmod 600 or 640", "file", p.KeyFile)
		}
	}
}

// Issues returns human-readable problems with the served certificates and
// key files (expired, not yet valid, expiring within 14 days, world-readable
// key) and whether any certificate has expired.
func (s *Store) Issues() (issues []string, expired bool) {
	now := time.Now()
	for _, c := range s.Certificates() {
		leaf := c.Leaf
		if leaf == nil {
			continue
		}
		id := fmt.Sprintf("listener %s: certificate %q (names %v)", s.name, leaf.Subject.String(), leaf.DNSNames)
		switch {
		case now.After(leaf.NotAfter):
			expired = true
			issues = append(issues, fmt.Sprintf("%s EXPIRED at %s", id, leaf.NotAfter.UTC().Format(time.RFC3339)))
		case now.Before(leaf.NotBefore):
			issues = append(issues, fmt.Sprintf("%s is not valid before %s", id, leaf.NotBefore.UTC().Format(time.RFC3339)))
		case leaf.NotAfter.Sub(now) < 14*24*time.Hour:
			issues = append(issues, fmt.Sprintf("%s expires at %s (less than 14 days)", id, leaf.NotAfter.UTC().Format(time.RFC3339)))
		}
	}
	for _, p := range s.pairs {
		if fi, err := os.Stat(p.KeyFile); err == nil && fi.Mode().Perm()&0o004 != 0 {
			issues = append(issues, fmt.Sprintf("listener %s: private key %s is world-readable (chmod 600 or 640)", s.name, p.KeyFile))
		}
	}
	return issues, expired
}
