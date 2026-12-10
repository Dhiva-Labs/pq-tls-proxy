package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeSelfSigned(t *testing.T, dir, base string, hosts ...string) (Pair, *x509.Certificate) {
	t.Helper()
	c, err := SelfSigned(hosts, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	p := Pair{CertFile: filepath.Join(dir, base+".crt"), KeyFile: filepath.Join(dir, base+".key")}
	if err := os.WriteFile(p.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, c.Leaf
}

// bumpMtime makes sure a rewrite is visible even on coarse-mtime filesystems.
func bumpMtime(t *testing.T, p Pair, d time.Duration) {
	t.Helper()
	ts := time.Now().Add(d)
	for _, f := range []string{p.CertFile, p.KeyFile} {
		if err := os.Chtimes(f, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
}

func serial(s *Store) string {
	c, _ := s.GetCertificate(&tls.ClientHelloInfo{})
	return c.Leaf.SerialNumber.String()
}

func TestInitialLoadErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewStore("x", nil, nil); err == nil {
		t.Fatal("expected error with no pairs")
	}
	if _, err := NewStore("x", []Pair{{CertFile: filepath.Join(dir, "nope.crt"), KeyFile: filepath.Join(dir, "nope.key")}}, nil); err == nil {
		t.Fatal("expected error for missing files")
	}
	p, _ := writeSelfSigned(t, dir, "a", "a.test")
	q, _ := writeSelfSigned(t, dir, "b", "b.test")
	if _, err := NewStore("x", []Pair{{CertFile: p.CertFile, KeyFile: q.KeyFile}}, nil); err == nil {
		t.Fatal("expected error for mismatched key")
	}
	if _, err := NewStore("x", []Pair{{CertFile: dir, KeyFile: p.KeyFile}}, nil); err == nil {
		t.Fatal("expected error for a directory as cert file")
	}
}

func TestReloadSwapsAndBadReloadKeepsOld(t *testing.T) {
	dir := t.TempDir()
	p, leaf1 := writeSelfSigned(t, dir, "srv", "localhost")
	s, err := NewStore("test", []Pair{p}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var results []error
	s.OnReload = func(err error) { results = append(results, err) }
	if serial(s) != leaf1.SerialNumber.String() {
		t.Fatal("initial cert not served")
	}

	// No change: nothing happens.
	if reloaded, _ := s.ReloadIfChanged(); reloaded {
		t.Fatal("reloaded without a change")
	}

	_, leaf2 := writeSelfSigned(t, dir, "srv", "localhost")
	bumpMtime(t, p, time.Second)
	reloaded, err := s.ReloadIfChanged()
	if !reloaded || err != nil {
		t.Fatalf("reloaded=%v err=%v", reloaded, err)
	}
	if serial(s) != leaf2.SerialNumber.String() {
		t.Fatal("new cert not served after reload")
	}

	// Corrupt cert: old one keeps serving.
	if err := os.WriteFile(p.CertFile, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	bumpMtime(t, p, 2*time.Second)
	reloaded, err = s.ReloadIfChanged()
	if !reloaded || err == nil {
		t.Fatalf("expected failed reload, got reloaded=%v err=%v", reloaded, err)
	}
	if serial(s) != leaf2.SerialNumber.String() {
		t.Fatal("bad reload replaced the served cert")
	}
	// A failed attempt is retried on the next check even without a file
	// change (it fails again here, the file is still garbage).
	if reloaded, err := s.ReloadIfChanged(); !reloaded || err == nil {
		t.Fatalf("failed reload not retried: reloaded=%v err=%v", reloaded, err)
	}
	// Deleted files: old cert keeps serving.
	os.Remove(p.CertFile)
	if err := s.Reload(); err == nil {
		t.Fatal("expected error with a deleted file")
	}
	if serial(s) != leaf2.SerialNumber.String() {
		t.Fatal("deleted file replaced the served cert")
	}
	if len(results) != 4 || results[0] != nil || results[1] == nil || results[2] == nil || results[3] == nil {
		t.Fatalf("OnReload results: %v", results)
	}
}

func TestWatchReloadsOnMtimeChange(t *testing.T) {
	dir := t.TempDir()
	p, _ := writeSelfSigned(t, dir, "srv", "localhost")
	s, err := NewStore("test", []Pair{p}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Watch(ctx, 20*time.Millisecond)

	_, leaf2 := writeSelfSigned(t, dir, "srv", "localhost")
	bumpMtime(t, p, time.Second)
	deadline := time.Now().Add(3 * time.Second)
	for serial(s) != leaf2.SerialNumber.String() {
		if time.Now().After(deadline) {
			t.Fatal("watcher did not pick up the new certificate")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSNISelection(t *testing.T) {
	dir := t.TempDir()
	pa, la := writeSelfSigned(t, dir, "a", "a.test")
	pb, lb := writeSelfSigned(t, dir, "b", "b.test", "*.b.test")
	s, err := NewStore("test", []Pair{pa, pb}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hello := func(name string) *tls.ClientHelloInfo {
		return &tls.ClientHelloInfo{
			ServerName:        name,
			SupportedVersions: []uint16{tls.VersionTLS13},
			SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		}
	}
	for name, want := range map[string]*x509.Certificate{"a.test": la, "b.test": lb, "x.b.test": lb, "other.test": la} {
		c, err := s.GetCertificate(hello(name))
		if err != nil {
			t.Fatal(err)
		}
		if !c.Leaf.Equal(want) {
			t.Errorf("%s: wrong certificate %v", name, c.Leaf.DNSNames)
		}
	}
}

func TestStaticStore(t *testing.T) {
	c, err := SelfSigned([]string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStatic("dev", c)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCertificate(nil)
	if err != nil || !got.Leaf.Equal(c.Leaf) {
		t.Fatal("static store did not serve its certificate")
	}
	if len(c.Leaf.IPAddresses) != 1 || len(c.Leaf.DNSNames) != 1 || c.Leaf.IsCA {
		t.Fatalf("unexpected self-signed cert: %v %v CA=%v", c.Leaf.DNSNames, c.Leaf.IPAddresses, c.Leaf.IsCA)
	}
}

func TestReadLimited(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, make([]byte, MaxPEMFileSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLimited(big); err == nil {
		t.Fatal("expected size error")
	}
}

// Regression: a reload that fails for a reason that does not change the
// files' mtime or size (here: permissions fixed afterwards with chmod) must
// be retried and eventually succeed.
func TestFailedReloadRetriedAfterPermissionFix(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	dir := t.TempDir()
	p, _ := writeSelfSigned(t, dir, "srv", "localhost")
	s, err := NewStore("test", []Pair{p}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, leaf2 := writeSelfSigned(t, dir, "srv", "localhost")
	bumpMtime(t, p, time.Second)
	if err := os.Chmod(p.KeyFile, 0o000); err != nil {
		t.Fatal(err)
	}
	if reloaded, err := s.ReloadIfChanged(); !reloaded || err == nil {
		t.Fatalf("expected a failed reload, got reloaded=%v err=%v", reloaded, err)
	}
	if err := os.Chmod(p.KeyFile, 0o600); err != nil { // changes ctime only
		t.Fatal(err)
	}
	reloaded, err := s.ReloadIfChanged()
	if !reloaded || err != nil {
		t.Fatalf("retry after chmod: reloaded=%v err=%v", reloaded, err)
	}
	if serial(s) != leaf2.SerialNumber.String() {
		t.Fatal("renewed certificate not served after the retry")
	}
	if reloaded, _ := s.ReloadIfChanged(); reloaded {
		t.Fatal("reloaded again after success without a change")
	}
}

func TestIssues(t *testing.T) {
	dir := t.TempDir()
	c, err := SelfSigned([]string{"old.test"}, -time.Hour) // NotAfter in the past
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	p := Pair{CertFile: filepath.Join(dir, "old.crt"), KeyFile: filepath.Join(dir, "old.key")}
	os.WriteFile(p.CertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600)
	os.WriteFile(p.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o644)
	s, err := NewStore("web", []Pair{p}, nil)
	if err != nil {
		t.Fatal(err)
	}
	issues, expired := s.Issues()
	all := fmt.Sprint(issues)
	if !expired || !strings.Contains(all, "EXPIRED") || !strings.Contains(all, "world-readable") {
		t.Fatalf("expired=%v issues=%v", expired, issues)
	}
	q, _ := writeSelfSigned(t, dir, "ok", "ok.test")
	s2, _ := NewStore("ok", []Pair{q}, nil)
	if is, exp := s2.Issues(); exp || len(is) != 1 || !strings.Contains(is[0], "less than 14 days") {
		t.Fatalf("1h cert: expired=%v issues=%v", exp, is) // writeSelfSigned certs are valid for 1h
	}
}

// logCounter counts log records by level.
type logCounter struct {
	mu     sync.Mutex
	counts map[slog.Level]int
	msgs   []string
}

func (c *logCounter) Enabled(context.Context, slog.Level) bool { return true }
func (c *logCounter) Handle(_ context.Context, r slog.Record) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts == nil {
		c.counts = map[slog.Level]int{}
	}
	c.counts[r.Level]++
	c.msgs = append(c.msgs, r.Message)
	return nil
}
func (c *logCounter) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *logCounter) WithGroup(string) slog.Handler      { return c }
func (c *logCounter) count(l slog.Level) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[l]
}

// Regression (round 2): de-duplication silenced explicit SIGHUP reloads,
// and lastErr survived the files returning to the served state.
func TestReloadErrorLogging(t *testing.T) {
	dir := t.TempDir()
	p, _ := writeSelfSigned(t, dir, "srv", "localhost")
	lc := &logCounter{}
	s, err := NewStore("test", []Pair{p}, slog.New(lc))
	if err != nil {
		t.Fatal(err)
	}
	origCert, _ := os.ReadFile(p.CertFile)
	origStat, _ := os.Stat(p.CertFile)

	os.WriteFile(p.CertFile, []byte("garbage"), 0o600)
	bumpMtime(t, p, time.Second)
	s.ReloadIfChanged()
	s.ReloadIfChanged() // automatic retry, same error: debug only
	if n := lc.count(slog.LevelError); n != 1 {
		t.Fatalf("after auto retries: %d error lines, want 1", n)
	}
	s.Reload() // explicit (SIGHUP): always visible
	if n := lc.count(slog.LevelError); n != 2 {
		t.Fatalf("explicit reload with a repeated error logged %d error lines, want 2", n)
	}

	// Files return to the served state (original content and mtime).
	os.WriteFile(p.CertFile, origCert, 0o600)
	os.Chtimes(p.CertFile, origStat.ModTime(), origStat.ModTime())
	os.Chtimes(p.KeyFile, origStat.ModTime(), origStat.ModTime())
	_, _ = s.ReloadIfChanged()
	// A new episode with the same error is logged visibly again.
	os.WriteFile(p.CertFile, []byte("garbage"), 0o600)
	bumpMtime(t, p, 3*time.Second)
	s.ReloadIfChanged()
	if n := lc.count(slog.LevelError); n != 3 {
		t.Fatalf("new failure episode logged %d error lines in total, want 3", n)
	}
}

// Regression (round 2): failing retries repeated the world-readable key
// warning for the pairs that did load.
func TestKeyPermissionWarningNotRepeatedOnRetries(t *testing.T) {
	dir := t.TempDir()
	pa, _ := writeSelfSigned(t, dir, "a", "a.test")
	pb, _ := writeSelfSigned(t, dir, "b", "b.test")
	os.Chmod(pa.KeyFile, 0o644)
	lc := &logCounter{}
	s, err := NewStore("test", []Pair{pa, pb}, slog.New(lc))
	if err != nil {
		t.Fatal(err)
	}
	if n := lc.count(slog.LevelWarn); n != 1 {
		t.Fatalf("startup: %d warnings, want 1", n)
	}
	os.WriteFile(pb.CertFile, []byte("garbage"), 0o600)
	bumpMtime(t, pb, time.Second)
	for i := 0; i < 10; i++ {
		s.ReloadIfChanged()
	}
	if n := lc.count(slog.LevelWarn); n != 1 {
		t.Fatalf("after 10 failing retries: %d warnings, want still 1 (%v)", n, lc.msgs)
	}
}
