// Package config defines the pqproxy configuration file format, strict
// decoding, defaults and validation.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Modes and policy values.
const (
	ModeHTTP = "http"
	ModeTCP  = "tcp"

	PQPrefer  = "prefer"
	PQRequire = "require"

	TLS12 = "1.2"
	TLS13 = "1.3"
)

// Defaults applied by ApplyDefaults.
const (
	DefaultAdminListen        = "127.0.0.1:9090"
	DefaultShutdownTimeout    = 30 * time.Second
	DefaultCertReloadInterval = 30 * time.Second
	DefaultHandshakeTimeout   = 10 * time.Second
	DefaultMaxConnections     = 10000
	DefaultReadHeaderTimeout  = 10 * time.Second
	DefaultIdleTimeout        = 120 * time.Second
	DefaultMaxHeaderBytes     = 64 << 10
	DefaultDialTimeout        = 10 * time.Second
	DefaultHSTSMaxAge         = 365 * 24 * time.Hour

	// http mode resource bounds.
	DefaultBodyIdleTimeout               = 60 * time.Second
	DefaultUpstreamResponseHeaderTimeout = 60 * time.Second
	DefaultMaxUpstreamConnections        = 1024
	DefaultMaxConcurrentStreams          = 100

	// tcp mode.
	DefaultTCPIdleTimeout = 10 * time.Minute

	// MaxConfigFileSize bounds how much of a config file is read.
	MaxConfigFileSize = 1 << 20
)

// Config is the top-level configuration document.
type Config struct {
	Log                Log        `json:"log"`
	Admin              Admin      `json:"admin"`
	ShutdownTimeout    Duration   `json:"shutdown_timeout"`
	CertReloadInterval Duration   `json:"cert_reload_interval"`
	Listeners          []Listener `json:"listeners"`
}

// Log configures structured logging.
type Log struct {
	Level  string `json:"level"`  // debug, info, warn, error (default info)
	Format string `json:"format"` // text or json (default text)
}

// Admin configures the separate admin listener (health and metrics).
type Admin struct {
	Listen   string `json:"listen"`   // default 127.0.0.1:9090
	Disabled bool   `json:"disabled"` // turn the admin listener off entirely
}

// Listener is one public TLS listener and its upstream.
type Listener struct {
	Name             string       `json:"name"`
	Mode             string       `json:"mode"`     // http or tcp
	Listen           string       `json:"listen"`   // host:port
	Upstream         string       `json:"upstream"` // http(s)://host:port[/prefix] or host:port
	MaxConnections   int          `json:"max_connections"`
	HandshakeTimeout Duration     `json:"handshake_timeout"`
	TLS              TLS          `json:"tls"`
	UpstreamTLS      *UpstreamTLS `json:"upstream_tls,omitempty"`
	HTTP             *HTTPOptions `json:"http,omitempty"`
	TCP              *TCPOptions  `json:"tcp,omitempty"`
}

// TLS is the client-facing TLS policy of a listener.
type TLS struct {
	Certificates []CertPair `json:"certificates"`
	MinVersion   string     `json:"min_version"` // "1.3" (default) or "1.2"
	PQMode       string     `json:"pq_mode"`     // "prefer" (default) or "require"
	ClientCAFile string     `json:"client_ca_file,omitempty"`

	// SelfSignedDev is set only by the -selfsigned command-line flag. It can
	// not be set from a configuration file.
	SelfSignedDev bool `json:"-"`
}

// CertPair is a PEM certificate chain and its private key.
type CertPair struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// UpstreamTLS configures verification of an https:// upstream.
type UpstreamTLS struct {
	CAFile             string `json:"ca_file,omitempty"`
	ServerName         string `json:"server_name,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

// HTTPOptions applies to listeners in http mode.
//
// Pointer fields distinguish "not set" (nil: the default applies) from an
// explicit zero (which disables the bound).
type HTTPOptions struct {
	PreserveHost      bool     `json:"preserve_host"`
	ReadHeaderTimeout Duration `json:"read_header_timeout"`
	IdleTimeout       Duration `json:"idle_timeout"`
	ReadTimeout       Duration `json:"read_timeout"`  // hard cap on the whole request incl. body; 0 disables
	WriteTimeout      Duration `json:"write_timeout"` // hard cap on the whole response; 0 disables
	MaxHeaderBytes    int      `json:"max_header_bytes"`

	// BodyIdleTimeout bounds how long a single read of the request body or a
	// single write of the response may make no progress. Long uploads,
	// downloads and streams keep working as long as data moves. 0 disables.
	BodyIdleTimeout *Duration `json:"body_idle_timeout,omitempty"`
	// UpstreamResponseHeaderTimeout bounds the time to wait for the upstream
	// to start responding (including waiting for a free upstream connection
	// slot). 0 disables.
	UpstreamResponseHeaderTimeout *Duration `json:"upstream_response_header_timeout,omitempty"`
	// MaxUpstreamConnections caps concurrent requests (and connections) to
	// the upstream for this listener. 0 means unlimited.
	MaxUpstreamConnections *int `json:"max_upstream_connections,omitempty"`
	// MaxConcurrentStreams caps in-flight requests per HTTP/2 client
	// connection.
	MaxConcurrentStreams int `json:"max_concurrent_streams"`
	// AllowedUpgrades lists the protocols clients may switch to with an
	// HTTP/1.1 Upgrade request. Default ["websocket"]; [] disables upgrades.
	AllowedUpgrades []string `json:"allowed_upgrades"`

	HSTS HSTS `json:"hsts"`
}

// HSTS controls the Strict-Transport-Security response header.
type HSTS struct {
	Enabled bool `json:"enabled"`
	// MaxAge defaults to one year when unset. An explicit "0s" sends
	// max-age=0, which tells browsers to forget a previously sent policy.
	MaxAge            *Duration `json:"max_age,omitempty"`
	IncludeSubdomains bool      `json:"include_subdomains"`
}

// TCPOptions applies to listeners in tcp mode.
type TCPOptions struct {
	ProxyProtocol bool     `json:"proxy_protocol"`
	DialTimeout   Duration `json:"dial_timeout"`
	// IdleTimeout closes a stream after no data moved in either direction
	// for this long. Default 10m; 0 disables.
	IdleTimeout *Duration `json:"idle_timeout,omitempty"`
}

// DurationPtr returns a pointer to d.
func DurationPtr(d time.Duration) *Duration { v := Duration(d); return &v }

// IntPtr returns a pointer to n.
func IntPtr(n int) *int { return &n }

// Get returns the duration, or 0 for a nil pointer.
func (d *Duration) Get() time.Duration {
	if d == nil {
		return 0
	}
	return time.Duration(*d)
}

// Duration is a time.Duration that is written in JSON as a Go duration
// string such as "10s" or "1m30s".
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalJSON accepts only duration strings.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"10s\", got %s", truncate(string(b), 32))
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %v", truncate(s, 32), err)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a string.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// Load reads, strictly decodes, applies defaults to and validates a
// configuration file.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxConfigFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if len(data) > MaxConfigFileSize {
		return nil, fmt.Errorf("config file %s is larger than %d bytes", path, MaxConfigFileSize)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse strictly decodes data, applies defaults and validates the result.
// Unknown fields, duplicate keys, keys not written exactly as documented
// (encoding/json would otherwise match them case-insensitively) and trailing
// data are rejected.
func Parse(data []byte) (*Config, error) {
	if err := checkKeys(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, decodeError(data, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("config: unexpected data after the top-level JSON object")
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func decodeError(data []byte, err error) error {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		line, col := position(data, se.Offset)
		return fmt.Errorf("config: JSON syntax error at line %d, column %d: %v", line, col, se)
	case errors.As(err, &te):
		line, col := position(data, te.Offset)
		return fmt.Errorf("config: line %d, column %d: field %q must be of type %s, got %s", line, col, te.Field, te.Type, te.Value)
	case errors.Is(err, io.EOF):
		return errors.New("config: file is empty")
	}
	return fmt.Errorf("config: %v", err)
}

func position(data []byte, offset int64) (line, col int) {
	if offset > int64(len(data)) {
		offset = int64(len(data))
	}
	line, col = 1, 1
	for _, b := range data[:offset] {
		if b == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

// ApplyDefaults fills in zero values with their documented defaults.
func (c *Config) ApplyDefaults() {
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "text"
	}
	if c.Admin.Listen == "" && !c.Admin.Disabled {
		c.Admin.Listen = DefaultAdminListen
	}
	if c.ShutdownTimeout == 0 {
		c.ShutdownTimeout = Duration(DefaultShutdownTimeout)
	}
	if c.CertReloadInterval == 0 {
		c.CertReloadInterval = Duration(DefaultCertReloadInterval)
	}
	for i := range c.Listeners {
		l := &c.Listeners[i]
		if l.Name == "" {
			l.Name = "listener-" + strconv.Itoa(i)
		}
		if l.MaxConnections == 0 {
			l.MaxConnections = DefaultMaxConnections
		}
		if l.HandshakeTimeout == 0 {
			l.HandshakeTimeout = Duration(DefaultHandshakeTimeout)
		}
		if l.TLS.MinVersion == "" {
			l.TLS.MinVersion = TLS13
		}
		if l.TLS.PQMode == "" {
			l.TLS.PQMode = PQPrefer
		}
		switch l.Mode {
		case ModeHTTP:
			if l.HTTP == nil {
				l.HTTP = &HTTPOptions{}
			}
			h := l.HTTP
			if h.ReadHeaderTimeout == 0 {
				h.ReadHeaderTimeout = Duration(DefaultReadHeaderTimeout)
			}
			if h.IdleTimeout == 0 {
				h.IdleTimeout = Duration(DefaultIdleTimeout)
			}
			if h.MaxHeaderBytes == 0 {
				h.MaxHeaderBytes = DefaultMaxHeaderBytes
			}
			if h.HSTS.Enabled && h.HSTS.MaxAge == nil {
				h.HSTS.MaxAge = DurationPtr(DefaultHSTSMaxAge)
			}
			if h.BodyIdleTimeout == nil {
				h.BodyIdleTimeout = DurationPtr(DefaultBodyIdleTimeout)
			}
			if h.UpstreamResponseHeaderTimeout == nil {
				h.UpstreamResponseHeaderTimeout = DurationPtr(DefaultUpstreamResponseHeaderTimeout)
			}
			if h.MaxUpstreamConnections == nil {
				h.MaxUpstreamConnections = IntPtr(DefaultMaxUpstreamConnections)
			}
			if h.MaxConcurrentStreams == 0 {
				h.MaxConcurrentStreams = DefaultMaxConcurrentStreams
			}
			if h.AllowedUpgrades == nil {
				h.AllowedUpgrades = []string{"websocket"}
			}
		case ModeTCP:
			if l.TCP == nil {
				l.TCP = &TCPOptions{}
			}
			if l.TCP.DialTimeout == 0 {
				l.TCP.DialTimeout = Duration(DefaultDialTimeout)
			}
			if l.TCP.IdleTimeout == nil {
				l.TCP.IdleTimeout = DurationPtr(DefaultTCPIdleTimeout)
			}
		}
	}
}

var (
	nameRE         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	upgradeTokenRE = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$%&'*+.^_|~-]{0,63}$`)
)

// Validate checks the configuration and returns all problems found, joined.
// It does not touch the file system; certificate files are loaded later.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("log.level: must be one of debug, info, warn, error (got %q)", c.Log.Level)
	}
	switch c.Log.Format {
	case "text", "json":
	default:
		add("log.format: must be \"text\" or \"json\" (got %q)", c.Log.Format)
	}
	if c.ShutdownTimeout < 0 {
		add("shutdown_timeout: must not be negative")
	}
	if c.CertReloadInterval.D() < time.Second {
		add("cert_reload_interval: must be at least 1s (got %s)", c.CertReloadInterval.D())
	}

	addrs := map[string]string{}
	if !c.Admin.Disabled {
		if err := checkListenAddr(c.Admin.Listen); err != nil {
			add("admin.listen: %v", err)
		} else {
			addrs[normalizeAddr(c.Admin.Listen)] = "admin"
		}
	}

	if len(c.Listeners) == 0 {
		add("listeners: at least one listener is required")
	}
	names := map[string]bool{}
	for i := range c.Listeners {
		l := &c.Listeners[i]
		p := fmt.Sprintf("listeners[%d]", i)
		if l.Name != "" {
			p = fmt.Sprintf("listeners[%d] (%s)", i, truncate(l.Name, 64))
		}
		ladd := func(format string, a ...any) { add(p+": "+format, a...) }

		if !nameRE.MatchString(l.Name) {
			ladd("name: must be 1-64 characters of letters, digits, '_', '.', '-' and start with a letter or digit")
		} else if names[l.Name] {
			ladd("name: duplicate listener name %q", l.Name)
		}
		names[l.Name] = true

		if err := checkListenAddr(l.Listen); err != nil {
			ladd("listen: %v", err)
		} else if !strings.HasSuffix(l.Listen, ":0") {
			key := normalizeAddr(l.Listen)
			if other, ok := addrs[key]; ok {
				ladd("listen: address %s is already used by %s", l.Listen, other)
			}
			addrs[key] = "listener " + l.Name
		}

		if l.MaxConnections < 1 {
			ladd("max_connections: must be at least 1")
		}
		if l.HandshakeTimeout.D() < 100*time.Millisecond || l.HandshakeTimeout.D() > 5*time.Minute {
			ladd("handshake_timeout: must be between 100ms and 5m (got %s)", l.HandshakeTimeout.D())
		}

		switch l.Mode {
		case ModeHTTP:
			validateHTTPUpstream(l, ladd)
			if l.TCP != nil {
				ladd("tcp: options are only valid when mode is \"tcp\"")
			}
			if h := l.HTTP; h != nil {
				if h.ReadHeaderTimeout < 0 || h.IdleTimeout < 0 || h.ReadTimeout < 0 || h.WriteTimeout < 0 {
					ladd("http: timeouts must not be negative")
				}
				if h.MaxHeaderBytes < 1024 || h.MaxHeaderBytes > 16<<20 {
					ladd("http.max_header_bytes: must be between 1024 and 16777216 (got %d)", h.MaxHeaderBytes)
				}
				if h.HSTS.Enabled && h.HSTS.MaxAge != nil {
					d := h.HSTS.MaxAge.Get()
					if d < 0 || d%time.Second != 0 {
						ladd("http.hsts.max_age: must be \"0s\" (revoke) or a whole number of seconds of at least 1s (got %s)", d)
					}
				}
				if !h.HSTS.Enabled && (h.HSTS.MaxAge != nil || h.HSTS.IncludeSubdomains) {
					ladd("http.hsts: max_age/include_subdomains set but hsts.enabled is false")
				}
				for name, d := range map[string]*Duration{
					"body_idle_timeout":                h.BodyIdleTimeout,
					"upstream_response_header_timeout": h.UpstreamResponseHeaderTimeout,
				} {
					if v := d.Get(); v < 0 || (v > 0 && v < 100*time.Millisecond) {
						ladd("http.%s: must be 0 (disabled) or at least 100ms (got %s)", name, v)
					}
				}
				if h.MaxUpstreamConnections != nil && *h.MaxUpstreamConnections < 0 {
					ladd("http.max_upstream_connections: must be 0 (unlimited) or positive")
				}
				if h.MaxConcurrentStreams < 1 || h.MaxConcurrentStreams > 1000 {
					ladd("http.max_concurrent_streams: must be between 1 and 1000 (got %d)", h.MaxConcurrentStreams)
				}
				for _, u := range h.AllowedUpgrades {
					if !upgradeTokenRE.MatchString(u) {
						ladd("http.allowed_upgrades: %q is not a valid lowercase protocol token", truncate(u, 32))
					} else if u == "h2c" {
						ladd("http.allowed_upgrades: \"h2c\" is refused: it would tunnel unparsed HTTP/2 to the upstream")
					}
				}
			}
		case ModeTCP:
			if err := checkHostPort(l.Upstream); err != nil {
				ladd("upstream: tcp mode needs host:port: %v", err)
			}
			if l.HTTP != nil {
				ladd("http: options are only valid when mode is \"http\"")
			}
			if l.UpstreamTLS != nil {
				ladd("upstream_tls: not supported in tcp mode (the upstream connection is plain TCP)")
			}
			if t := l.TCP; t != nil {
				if t.DialTimeout < 0 {
					ladd("tcp: timeouts must not be negative")
				}
				if v := t.IdleTimeout.Get(); v < 0 || (v > 0 && v < 100*time.Millisecond) {
					ladd("tcp.idle_timeout: must be 0 (disabled) or at least 100ms (got %s)", v)
				}
			}
		case "":
			ladd("mode: required, must be \"http\" or \"tcp\"")
		default:
			ladd("mode: must be \"http\" or \"tcp\" (got %q)", truncate(l.Mode, 32))
		}

		t := &l.TLS
		switch t.MinVersion {
		case TLS12, TLS13:
		default:
			ladd("tls.min_version: must be \"1.2\" or \"1.3\" (got %q)", truncate(t.MinVersion, 16))
		}
		switch t.PQMode {
		case PQPrefer:
		case PQRequire:
			if t.MinVersion == TLS12 {
				ladd("tls: pq_mode \"require\" cannot be combined with min_version \"1.2\" (hybrid post-quantum key exchange needs TLS 1.3)")
			}
		default:
			ladd("tls.pq_mode: must be \"prefer\" or \"require\" (got %q)", truncate(t.PQMode, 16))
		}
		if len(t.Certificates) == 0 && !t.SelfSignedDev {
			ladd("tls.certificates: at least one cert_file/key_file pair is required")
		}
		for j, cp := range t.Certificates {
			if cp.CertFile == "" || cp.KeyFile == "" {
				ladd("tls.certificates[%d]: cert_file and key_file are both required", j)
			}
		}
	}
	return errors.Join(errs...)
}

func validateHTTPUpstream(l *Listener, ladd func(string, ...any)) {
	if l.Upstream == "" {
		ladd("upstream: required (for example http://127.0.0.1:8080)")
		return
	}
	u, err := url.Parse(l.Upstream)
	if err != nil {
		ladd("upstream: invalid URL: %v", err)
		return
	}
	switch u.Scheme {
	case "http", "https":
	default:
		ladd("upstream: scheme must be http or https (got %q)", truncate(u.Scheme, 16))
		return
	}
	if u.Host == "" || u.Hostname() == "" {
		ladd("upstream: missing host")
	}
	if u.User != nil {
		ladd("upstream: credentials in the URL are not supported")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		ladd("upstream: query, fragment and opaque URLs are not supported")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			ladd("upstream: invalid port %q", truncate(p, 16))
		}
	}
	if p := u.EscapedPath(); p != "" {
		if hasDotSegment(p) || strings.Contains(p, "//") || strings.ContainsAny(p, "\\;") {
			ladd("upstream: path %q must be clean (no dot-segments, empty segments, ';' or '\\')", truncate(p, 64))
		}
	}
	if l.UpstreamTLS != nil && u.Scheme != "https" {
		ladd("upstream_tls: only valid with an https:// upstream")
	}
}

func checkListenAddr(addr string) error {
	if addr == "" {
		return errors.New("required (host:port, for example :8443 or 127.0.0.1:8443)")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %v", truncate(addr, 64), err)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("invalid port in %q", truncate(addr, 64))
	}
	if host != "" {
		if _, err := netip.ParseAddr(host); err != nil && host != "localhost" {
			return fmt.Errorf("listen host must be an IP address or empty (got %q)", truncate(host, 64))
		}
	}
	return nil
}

func checkHostPort(addr string) error {
	if addr == "" {
		return errors.New("required")
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q: %v", truncate(addr, 64), err)
	}
	if host == "" {
		return errors.New("missing host")
	}
	if strings.ContainsAny(host, "/?#@ ") {
		return fmt.Errorf("invalid host %q", truncate(host, 64))
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid port %q", truncate(port, 16))
	}
	return nil
}

// normalizeAddr maps equivalent listen addresses to the same key so duplicate
// ports are detected (":8443" and "0.0.0.0:8443" collide).
func normalizeAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0", "::":
		return "*:" + port
	}
	return net.JoinHostPort(host, port)
}

// Warnings returns non-fatal but noteworthy configuration choices. It should
// be called on a validated config.
func (c *Config) Warnings() []string {
	var w []string
	if !c.Admin.Disabled && !isLoopbackListen(c.Admin.Listen) {
		w = append(w, fmt.Sprintf("admin.listen %s is not a loopback address; /metrics and health endpoints are unauthenticated, restrict access with a firewall or network policy", c.Admin.Listen))
	}
	for _, l := range c.Listeners {
		if l.TLS.MinVersion == TLS12 {
			w = append(w, fmt.Sprintf("listener %s: min_version 1.2 allows TLS 1.2 clients, whose key exchange is NOT post-quantum", l.Name))
		}
		if l.UpstreamTLS != nil && l.UpstreamTLS.InsecureSkipVerify {
			w = append(w, fmt.Sprintf("listener %s: upstream_tls.insecure_skip_verify is enabled; the upstream certificate is NOT verified and the upstream hop is open to interception", l.Name))
		}
		if l.Mode == ModeHTTP && l.HTTP != nil && l.HTTP.HSTS.Enabled {
			if secs := int64(l.HTTP.HSTS.MaxAge.Get() / time.Second); secs == 0 {
				w = append(w, fmt.Sprintf("listener %s: HSTS max-age=0: browsers will DROP any HSTS policy previously sent for this host", l.Name))
			} else {
				w = append(w, fmt.Sprintf("listener %s: HSTS is enabled with max-age=%d (%s); browsers will refuse plain HTTP for this host for that long", l.Name, secs, l.HTTP.HSTS.MaxAge.Get()))
			}
		}
		if l.Mode == ModeTCP && l.TCP != nil && l.TCP.IdleTimeout.Get() == 0 {
			w = append(w, fmt.Sprintf("listener %s: tcp.idle_timeout is disabled; idle clients hold a connection slot and an upstream connection until they close", l.Name))
		}
		if l.Mode == ModeHTTP && l.HTTP != nil {
			if l.HTTP.BodyIdleTimeout.Get() == 0 {
				w = append(w, fmt.Sprintf("listener %s: http.body_idle_timeout is disabled; stalled request bodies and clients that stop reading are never timed out", l.Name))
			}
			if l.HTTP.MaxUpstreamConnections != nil && *l.HTTP.MaxUpstreamConnections == 0 {
				w = append(w, fmt.Sprintf("listener %s: http.max_upstream_connections is unlimited; up to max_connections x max_concurrent_streams requests can reach the upstream at once", l.Name))
			}
		}
	}
	return w
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// hasDotSegment reports whether an escaped URL path contains a "." or ".."
// segment, in plain or percent-encoded form.
func hasDotSegment(escaped string) bool {
	for _, seg := range strings.Split(escaped, "/") {
		dec, err := url.PathUnescape(seg)
		if err != nil {
			return true
		}
		if dec == "." || dec == ".." {
			return true
		}
	}
	return false
}

// checkKeys walks the JSON document and rejects duplicate object keys and
// keys that are not lowercase ASCII [a-z0-9_]. encoding/json matches field names
// case-insensitively and lets the last duplicate win, so without this check
// `"pq_mode":"require","pq_mode":"prefer"` or a stray `"Client_CA_File":""`
// would silently weaken the policy. Every documented key is lowercase.
func checkKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	type frame struct {
		object bool
		keys   map[string]bool
		expect bool // next token in an object is a key
	}
	var stack []*frame
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return nil // syntax errors are reported by the main decoder
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if key, ok := tok.(string); ok && top != nil && top.object && top.expect {
			// Every documented key is [a-z0-9_]. Anything else is rejected,
			// including non-ASCII letters that encoding/json folds onto an
			// ASCII field name (U+017F long s matches "s", U+212A matches "k").
			for i := 0; i < len(key); i++ {
				if c := key[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
					line, col := position(data, off)
					return fmt.Errorf("config: line %d, column %d: unknown field %q (keys are lowercase ASCII letters, digits and '_')", line, col, truncate(key, 64))
				}
			}
			if top.keys[key] {
				line, col := position(data, off)
				return fmt.Errorf("config: line %d, column %d: duplicate key %q", line, col, truncate(key, 64))
			}
			top.keys[key] = true
			top.expect = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, keys: map[string]bool{}, expect: true})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		// A complete value was consumed: the enclosing object expects a key.
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].expect = true
		}
	}
}
