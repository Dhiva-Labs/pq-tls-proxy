package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runCLI(args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = run(args, &o, &e)
	return code, o.String(), e.String()
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI("version")
	if code != 0 || !strings.Contains(out, "pqproxy ") || !strings.Contains(out, "X25519MLKEM768 available") {
		t.Fatalf("code %d output %q", code, out)
	}
}

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(bad, []byte(`{"listeners":[{"mode":"http","bogus":true}]}`), 0o600)
	code, _, errOut := runCLI("check", "-config", bad)
	if code != 1 || !strings.Contains(errOut, `unknown field "bogus"`) {
		t.Fatalf("code %d stderr %q", code, errOut)
	}

	// Valid structure but missing certificate files: check loads them.
	missing := filepath.Join(dir, "missing.json")
	os.WriteFile(missing, []byte(`{"listeners":[{"name":"web","mode":"http","listen":":8443","upstream":"http://127.0.0.1:8080",
		"tls":{"certificates":[{"cert_file":"/nonexistent/c.pem","key_file":"/nonexistent/k.pem"}]}}]}`), 0o600)
	code, _, errOut = runCLI("check", "-config", missing)
	if code != 1 || !strings.Contains(errOut, "/nonexistent/c.pem") {
		t.Fatalf("code %d stderr %q", code, errOut)
	}

	code, _, _ = runCLI("check")
	if code != 2 {
		t.Fatalf("check without -config: code %d", code)
	}
}

func TestFlagValidation(t *testing.T) {
	cases := map[string][]string{
		"config plus quick-start": {"-config", "x.json", "-listen", ":8443"},
		"missing cert":            {"-listen", ":8443", "-upstream", "http://127.0.0.1:8080"},
		"selfsigned plus cert":    {"-listen", ":8443", "-upstream", "http://127.0.0.1:8080", "-selfsigned", "-cert", "c.pem"},
		"bad pq mode":             {"-listen", ":8443", "-upstream", "http://127.0.0.1:8080", "-selfsigned", "-pq-mode", "always"},
		"require with tls12":      {"-listen", ":8443", "-upstream", "http://127.0.0.1:8080", "-selfsigned", "-pq-mode", "require", "-min-tls", "1.2"},
		"proxy protocol in http":  {"-listen", ":8443", "-upstream", "http://127.0.0.1:8080", "-selfsigned", "-proxy-protocol"},
		"stray argument":          {"-listen", ":8443", "extra"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, _, errOut := runCLI(args...)
			if code == 0 {
				t.Fatalf("expected failure, stderr %q", errOut)
			}
		})
	}
}

func TestQuickStartConfig(t *testing.T) {
	cfg, err := quickStartConfig(&runFlags{listen: ":8443", upstream: "127.0.0.1:5432", mode: "tcp",
		selfSigned: true, pqMode: "require", minTLS: "1.3", admin: "off", logFormat: "json", logLevel: "debug",
		proxyProtocol: true})
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.Listeners[0]
	if !cfg.Admin.Disabled || l.Mode != "tcp" || !l.TCP.ProxyProtocol || !l.TLS.SelfSignedDev || l.TLS.PQMode != "require" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

// writeCert writes a self-signed cert valid from notBefore to notAfter and
// returns a config file using it.
func writeCertConfig(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "check-test"},
		DNSNames: []string{"localhost"}, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	crt, k := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(k, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
	cfg := filepath.Join(dir, "cfg.json")
	os.WriteFile(cfg, []byte(`{"listeners":[{"name":"web","mode":"http","listen":":8443","upstream":"http://127.0.0.1:8080",
		"tls":{"certificates":[{"cert_file":"`+crt+`","key_file":"`+k+`"}]}}]}`), 0o600)
	return cfg
}

// Regression: check used to discard certificate warnings and report OK.
func TestCheckCertificateValidity(t *testing.T) {
	now := time.Now()
	code, out, errOut := runCLI("check", "-config", writeCertConfig(t, now.Add(-48*time.Hour), now.Add(-time.Hour)))
	if code != 1 || !strings.Contains(out, "EXPIRED") || !strings.Contains(errOut, "expired") {
		t.Fatalf("expired: code %d out %q err %q", code, out, errOut)
	}
	code, out, _ = runCLI("check", "-config", writeCertConfig(t, now.Add(time.Hour), now.Add(48*time.Hour)))
	if code != 0 || !strings.Contains(out, "not valid before") || !strings.Contains(out, "configuration OK") {
		t.Fatalf("not yet valid: code %d out %q", code, out)
	}
	code, out, _ = runCLI("check", "-config", writeCertConfig(t, now.Add(-time.Hour), now.Add(90*24*time.Hour)))
	if code != 0 || strings.Contains(out, "warning") {
		t.Fatalf("valid: code %d out %q", code, out)
	}
}
