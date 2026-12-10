package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const minimal = `{
  "listeners": [{
    "name": "web",
    "mode": "http",
    "listen": ":8443",
    "upstream": "http://127.0.0.1:8080",
    "tls": {"certificates": [{"cert_file": "c.pem", "key_file": "k.pem"}]}
  }]
}`

func TestParseMinimalAppliesDefaults(t *testing.T) {
	cfg, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.Listeners[0]
	checks := []struct {
		name string
		ok   bool
	}{
		{"admin listen", cfg.Admin.Listen == DefaultAdminListen},
		{"log level", cfg.Log.Level == "info" && cfg.Log.Format == "text"},
		{"shutdown timeout", cfg.ShutdownTimeout.D() == DefaultShutdownTimeout},
		{"min version", l.TLS.MinVersion == TLS13},
		{"pq mode", l.TLS.PQMode == PQPrefer},
		{"handshake timeout", l.HandshakeTimeout.D() == DefaultHandshakeTimeout},
		{"max conns", l.MaxConnections == DefaultMaxConnections},
		{"http opts", l.HTTP != nil && l.HTTP.ReadHeaderTimeout.D() == DefaultReadHeaderTimeout &&
			l.HTTP.IdleTimeout.D() == DefaultIdleTimeout && l.HTTP.MaxHeaderBytes == DefaultMaxHeaderBytes},
		{"hsts off", !l.HTTP.HSTS.Enabled},
		{"no tcp opts", l.TCP == nil},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("default not applied: %s", c.name)
		}
	}
	if w := cfg.Warnings(); len(w) != 0 {
		t.Errorf("unexpected warnings: %v", w)
	}
}

func TestParseFullExample(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "pqproxy.json"))
	if err != nil {
		t.Skip("example config not present:", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("examples/pqproxy.json does not validate: %v", err)
	}
	if len(cfg.Listeners) < 2 {
		t.Fatalf("example should show both modes, got %d listeners", len(cfg.Listeners))
	}
}

func TestStrictDecoding(t *testing.T) {
	cases := map[string]struct {
		in   string
		want string
	}{
		"unknown top-level field": {`{"listeners":[], "bogus": 1}`, `unknown field "bogus"`},
		"unknown nested field":    {strings.Replace(minimal, `"mode"`, `"insecure": true, "mode"`, 1), `unknown field "insecure"`},
		"trailing data":           {minimal + `{}`, "unexpected data"},
		"syntax error line":       {"{\n\"listeners\": [,]}", "line 2"},
		"wrong type":              {`{"listeners": [{"max_connections": "ten"}]}`, "max_connections"},
		"numeric duration":        {`{"shutdown_timeout": 30}`, "duration must be a string"},
		"bad duration":            {`{"shutdown_timeout": "30 parsecs"}`, "invalid duration"},
		"empty":                   {``, "empty"},
		"self-signed not allowed": {strings.Replace(minimal, `"certificates"`, `"SelfSignedDev": true, "certificates"`, 1), "unknown field"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func validListener() Listener {
	return Listener{
		Name: "web", Mode: ModeHTTP, Listen: ":8443", Upstream: "http://127.0.0.1:8080",
		TLS: TLS{Certificates: []CertPair{{CertFile: "c", KeyFile: "k"}}},
	}
}

func TestValidation(t *testing.T) {
	cases := map[string]struct {
		mut  func(c *Config)
		want string
	}{
		"no listeners":          {func(c *Config) { c.Listeners = nil }, "at least one listener"},
		"bad mode":              {func(c *Config) { c.Listeners[0].Mode = "udp" }, `must be "http" or "tcp"`},
		"missing mode":          {func(c *Config) { c.Listeners[0].Mode = "" }, "mode: required"},
		"bad listen":            {func(c *Config) { c.Listeners[0].Listen = "8443" }, "listen: invalid address"},
		"hostname listen":       {func(c *Config) { c.Listeners[0].Listen = "example.com:443" }, "IP address"},
		"bad port":              {func(c *Config) { c.Listeners[0].Listen = ":99999" }, "invalid port"},
		"ftp upstream":          {func(c *Config) { c.Listeners[0].Upstream = "ftp://x:21" }, "scheme must be http or https"},
		"upstream creds":        {func(c *Config) { c.Listeners[0].Upstream = "http://u:p@127.0.0.1:80" }, "credentials"},
		"upstream query":        {func(c *Config) { c.Listeners[0].Upstream = "http://127.0.0.1:80/?a=b" }, "query"},
		"upstream no host":      {func(c *Config) { c.Listeners[0].Upstream = "http:///path" }, "missing host"},
		"no certs":              {func(c *Config) { c.Listeners[0].TLS.Certificates = nil }, "at least one cert_file"},
		"half pair":             {func(c *Config) { c.Listeners[0].TLS.Certificates[0].KeyFile = "" }, "both required"},
		"bad min version":       {func(c *Config) { c.Listeners[0].TLS.MinVersion = "1.1" }, "min_version"},
		"bad pq mode":           {func(c *Config) { c.Listeners[0].TLS.PQMode = "maybe" }, "pq_mode"},
		"require with 1.2":      {func(c *Config) { c.Listeners[0].TLS.PQMode = PQRequire; c.Listeners[0].TLS.MinVersion = TLS12 }, "cannot be combined"},
		"upstream_tls on http":  {func(c *Config) { c.Listeners[0].UpstreamTLS = &UpstreamTLS{CAFile: "x"} }, "only valid with an https://"},
		"tcp opts in http mode": {func(c *Config) { c.Listeners[0].TCP = &TCPOptions{} }, "only valid when mode is \"tcp\""},
		"duplicate names": {func(c *Config) {
			l := validListener()
			l.Listen = ":9443"
			c.Listeners = append(c.Listeners, l)
		}, "duplicate listener name"},
		"duplicate address": {func(c *Config) {
			l := validListener()
			l.Name = "other"
			l.Listen = "0.0.0.0:8443"
			c.Listeners = append(c.Listeners, l)
		}, "already used"},
		"admin collides": {func(c *Config) { c.Admin.Listen = "0.0.0.0:8443" }, "already used by admin"},
		"bad name":       {func(c *Config) { c.Listeners[0].Name = "has space" }, "name: must be"},
		"tiny header":    {func(c *Config) { c.Listeners[0].HTTP = &HTTPOptions{MaxHeaderBytes: 10} }, "max_header_bytes"},
		"hsts disabled but configured": {func(c *Config) {
			c.Listeners[0].HTTP = &HTTPOptions{HSTS: HSTS{IncludeSubdomains: true}}
		}, "hsts.enabled is false"},
		"handshake timeout too long": {func(c *Config) { c.Listeners[0].HandshakeTimeout = Duration(time.Hour) }, "handshake_timeout"},
		"reload interval too short":  {func(c *Config) { c.CertReloadInterval = Duration(time.Millisecond) }, "cert_reload_interval"},
		"bad log level":              {func(c *Config) { c.Log.Level = "verbose" }, "log.level"},
		"bad log format":             {func(c *Config) { c.Log.Format = "xml" }, "log.format"},
		"negative max conns":         {func(c *Config) { c.Listeners[0].MaxConnections = -1 }, "max_connections"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := &Config{Listeners: []Listener{validListener()}}
			tc.mut(c)
			c.ApplyDefaults()
			err := c.Validate()
			if err == nil {
				t.Fatal("expected a validation error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestValidationTCPMode(t *testing.T) {
	ok := Listener{Name: "db", Mode: ModeTCP, Listen: ":5433", Upstream: "127.0.0.1:5432",
		TLS: TLS{Certificates: []CertPair{{CertFile: "c", KeyFile: "k"}}}}
	c := &Config{Listeners: []Listener{ok}}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Listeners[0].TCP == nil || c.Listeners[0].TCP.DialTimeout.D() != DefaultDialTimeout || c.Listeners[0].TCP.ProxyProtocol {
		t.Fatal("tcp defaults not applied (proxy_protocol must default to off)")
	}
	for name, mut := range map[string]func(l *Listener){
		"url upstream":    func(l *Listener) { l.Upstream = "http://127.0.0.1:5432" },
		"no port":         func(l *Listener) { l.Upstream = "127.0.0.1" },
		"upstream_tls":    func(l *Listener) { l.UpstreamTLS = &UpstreamTLS{} },
		"http options":    func(l *Listener) { l.HTTP = &HTTPOptions{} },
		"zero port":       func(l *Listener) { l.Upstream = "127.0.0.1:0" },
		"empty host":      func(l *Listener) { l.Upstream = ":5432" },
		"negative idle":   func(l *Listener) { l.TCP = &TCPOptions{IdleTimeout: DurationPtr(-1)} },
		"weird host char": func(l *Listener) { l.Upstream = "a/b:5432" },
	} {
		t.Run(name, func(t *testing.T) {
			l := ok
			mut(&l)
			c := &Config{Listeners: []Listener{l}}
			c.ApplyDefaults()
			if err := c.Validate(); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestAllErrorsReported(t *testing.T) {
	c := &Config{Log: Log{Level: "loud"}, Listeners: []Listener{{Name: "x", Mode: "bogus", Listen: "nope"}}}
	c.ApplyDefaults()
	err := c.Validate()
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"log.level", "listen:", "mode:", "certificates"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
	if !strings.Contains(err.Error(), "listeners[0] (x)") {
		t.Errorf("errors should name the listener: %v", err)
	}
}

func TestWarnings(t *testing.T) {
	l := validListener()
	l.TLS.MinVersion = TLS12
	l.Upstream = "https://10.0.0.5"
	l.UpstreamTLS = &UpstreamTLS{InsecureSkipVerify: true}
	l.HTTP = &HTTPOptions{HSTS: HSTS{Enabled: true}}
	c := &Config{Admin: Admin{Listen: "0.0.0.0:9090"}, Listeners: []Listener{l}}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	w := strings.Join(c.Warnings(), "\n")
	for _, want := range []string{"not a loopback", "NOT post-quantum", "insecure_skip_verify", "HSTS"} {
		if !strings.Contains(w, want) {
			t.Errorf("missing warning %q in:\n%s", want, w)
		}
	}
	if c.Listeners[0].HTTP.HSTS.MaxAge.Get() != DefaultHSTSMaxAge {
		t.Error("HSTS max_age default not applied")
	}
}

func TestAdminDisabled(t *testing.T) {
	c := &Config{Admin: Admin{Disabled: true}, Listeners: []Listener{validListener()}}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Admin.Listen != "" {
		t.Fatal("disabled admin should not get a default address")
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.json")
	if err := os.WriteFile(p, []byte(minimal), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("expected error for a missing file")
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, MaxConfigFileSize+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("expected size error, got %v", err)
	}
}

// Regression: encoding/json alone accepts duplicate and case-variant keys
// (last one wins), which could silently downgrade pq_mode or drop mTLS.
func TestDuplicateAndCaseVariantKeysRejected(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"duplicate key": {strings.Replace(minimal, `"certificates"`,
			`"pq_mode": "require", "pq_mode": "prefer", "certificates"`, 1), `duplicate key "pq_mode"`},
		"case-variant duplicate": {strings.Replace(minimal, `"certificates"`,
			`"client_ca_file": "ca.pem", "Client_CA_File": "", "certificates"`, 1), `unknown field "Client_CA_File"`},
		"case-variant single key": {strings.Replace(minimal, `"tls"`, `"TLS"`, 1), `unknown field "TLS"`},
		"duplicated object": {strings.Replace(minimal, `"tls":`,
			`"tls": {"pq_mode": "require"}, "tls":`, 1), `duplicate key "tls"`},
		"duplicate top-level": {strings.Replace(minimal, `{
  "listeners"`, `{"log": {}, "log": {}, "listeners"`, 1), `duplicate key "log"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
	// Same key names in different objects are fine.
	ok := `{"listeners": [
	  {"name": "a", "mode": "http", "listen": ":1", "upstream": "http://127.0.0.1:2", "tls": {"certificates": [{"cert_file": "c", "key_file": "k"}]}},
	  {"name": "b", "mode": "http", "listen": ":3", "upstream": "http://127.0.0.1:4", "tls": {"certificates": [{"cert_file": "c", "key_file": "k"}]}}]}`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatal(err)
	}
}

func TestNewDefaultsAndExplicitZero(t *testing.T) {
	cfg, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	h := cfg.Listeners[0].HTTP
	if h.BodyIdleTimeout.Get() != DefaultBodyIdleTimeout ||
		h.UpstreamResponseHeaderTimeout.Get() != DefaultUpstreamResponseHeaderTimeout ||
		*h.MaxUpstreamConnections != DefaultMaxUpstreamConnections ||
		h.MaxConcurrentStreams != DefaultMaxConcurrentStreams ||
		len(h.AllowedUpgrades) != 1 || h.AllowedUpgrades[0] != "websocket" {
		t.Fatalf("http defaults: %+v", h)
	}
	zero := strings.Replace(minimal, `"tls"`, `"http": {"body_idle_timeout": "0s", "upstream_response_header_timeout": "0s",
	  "max_upstream_connections": 0, "allowed_upgrades": []}, "tls"`, 1)
	cfg, err = Parse([]byte(zero))
	if err != nil {
		t.Fatal(err)
	}
	h = cfg.Listeners[0].HTTP
	if h.BodyIdleTimeout.Get() != 0 || h.UpstreamResponseHeaderTimeout.Get() != 0 ||
		*h.MaxUpstreamConnections != 0 || len(h.AllowedUpgrades) != 0 {
		t.Fatalf("explicit zero must disable: %+v", h)
	}
	if w := strings.Join(cfg.Warnings(), "\n"); !strings.Contains(w, "body_idle_timeout is disabled") ||
		!strings.Contains(w, "max_upstream_connections is unlimited") {
		t.Fatalf("missing warnings: %s", w)
	}

	tcp := `{"listeners": [{"name": "db", "mode": "tcp", "listen": ":5433", "upstream": "127.0.0.1:5432",
	  "tls": {"certificates": [{"cert_file": "c", "key_file": "k"}]}}]}`
	cfg, err = Parse([]byte(tcp))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listeners[0].TCP.IdleTimeout.Get() != DefaultTCPIdleTimeout {
		t.Fatalf("tcp idle default %v", cfg.Listeners[0].TCP.IdleTimeout.Get())
	}
	cfg, err = Parse([]byte(strings.Replace(tcp, `"tls"`, `"tcp": {"idle_timeout": "0s"}, "tls"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listeners[0].TCP.IdleTimeout.Get() != 0 || !strings.Contains(strings.Join(cfg.Warnings(), "\n"), "idle_timeout is disabled") {
		t.Fatal("explicit tcp idle_timeout 0s must disable it, with a warning")
	}
}

func TestHSTSMaxAge(t *testing.T) {
	withHSTS := func(h string) string {
		return strings.Replace(minimal, `"tls"`, `"http": {"hsts": `+h+`}, "tls"`, 1)
	}
	cfg, err := Parse([]byte(withHSTS(`{"enabled": true, "max_age": "0s"}`)))
	if err != nil {
		t.Fatalf("max_age 0s (revocation) must be accepted: %v", err)
	}
	if cfg.Listeners[0].HTTP.HSTS.MaxAge.Get() != 0 {
		t.Fatal("explicit 0s was replaced by the default")
	}
	if !strings.Contains(strings.Join(cfg.Warnings(), "\n"), "max-age=0") {
		t.Fatal("missing revocation warning")
	}
	for _, bad := range []string{`"500ms"`, `"1500ms"`, `"-1s"`} {
		if _, err := Parse([]byte(withHSTS(`{"enabled": true, "max_age": ` + bad + `}`))); err == nil ||
			!strings.Contains(err.Error(), "whole number of seconds") {
			t.Errorf("max_age %s: got %v", bad, err)
		}
	}
	if _, err := Parse([]byte(withHSTS(`{"enabled": false, "max_age": "0s"}`))); err == nil {
		t.Error("max_age with hsts disabled must be rejected")
	}
	cfg, err = Parse([]byte(withHSTS(`{"enabled": true}`)))
	if err != nil || cfg.Listeners[0].HTTP.HSTS.MaxAge.Get() != DefaultHSTSMaxAge {
		t.Fatalf("default max_age: %v %v", err, cfg)
	}
}

func TestNewHTTPOptionValidation(t *testing.T) {
	cases := map[string]struct{ http, want string }{
		"h2c upgrade":       {`{"allowed_upgrades": ["websocket", "h2c"]}`, `"h2c" is refused`},
		"bad token":         {`{"allowed_upgrades": ["Web Socket"]}`, "not a valid lowercase protocol token"},
		"tiny body idle":    {`{"body_idle_timeout": "1ms"}`, "body_idle_timeout"},
		"negative upstream": {`{"upstream_response_header_timeout": "-1s"}`, "upstream_response_header_timeout"},
		"negative max up":   {`{"max_upstream_connections": -1}`, "max_upstream_connections"},
		"streams too high":  {`{"max_concurrent_streams": 5000}`, "max_concurrent_streams"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(strings.Replace(minimal, `"tls"`, `"http": `+tc.http+`, "tls"`, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestUpstreamPathMustBeClean(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:8080/app/../admin", "http://127.0.0.1:8080/app/%2e%2e/x",
		"http://127.0.0.1:8080/a//b", "http://127.0.0.1:8080/a;b", "http://127.0.0.1:8080/./a"} {
		l := validListener()
		l.Upstream = u
		c := &Config{Listeners: []Listener{l}}
		c.ApplyDefaults()
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must be clean") {
			t.Errorf("%s: got %v", u, err)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8080/app", "http://127.0.0.1:8080/app/", "http://127.0.0.1:8080/v1.2/x"} {
		l := validListener()
		l.Upstream = u
		c := &Config{Listeners: []Listener{l}}
		c.ApplyDefaults()
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestComposeExampleConfig(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "compose-pqproxy.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatal(err)
	}
}

// Regression (round 2): U+017F (long s) is lowercase, so a lowercase check
// let "tlſ" through, and encoding/json folds it onto "tls".
func TestNonASCIIKeyAliasesRejected(t *testing.T) {
	base := `{"listeners": [{"name": "web", "mode": "http", "listen": ":8443", "upstream": "http://127.0.0.1:8080",
	  "tls": {"certificates": [{"cert_file": "c", "key_file": "k"}], "pq_mode": "require"}, %s}]}`
	for name, extra := range map[string]string{
		"raw tlſ":       "\"tlſ\": {\"pq_mode\": \"prefer\"}",
		"escaped tlſ":   `"tlſ": {"pq_mode": "prefer"}`,
		"hſtſ":          "\"http\": {\"hsts\": {\"enabled\": true}, \"hſtſ\": {\"enabled\": false}}",
		"kelvin sign":   "\"http\": {\"Keep\": 1}",
		"uppercase key": `"Mode": "tcp"`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(fmt.Sprintf(base, extra)))
			if err == nil || !strings.Contains(err.Error(), "unknown field") {
				t.Fatalf("got %v, want an unknown field error", err)
			}
		})
	}
}
