// Command pqproxy is a TLS-terminating reverse proxy that negotiates hybrid
// post-quantum key exchange (X25519MLKEM768) in front of unmodified
// applications.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/proxy"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/version"
)

const usage = `pqproxy - TLS termination with hybrid post-quantum key exchange (X25519MLKEM768)

Usage:
  pqproxy -config pqproxy.json             run from a configuration file
  pqproxy -listen :8443 -upstream http://127.0.0.1:8080 -cert cert.pem -key key.pem
                                           run a single listener from flags
  pqproxy -listen :8443 -upstream http://127.0.0.1:8080 -selfsigned
                                           quick trial with an in-memory DEV-ONLY certificate
  pqproxy check -config pqproxy.json       validate a configuration (and load its files), then exit
  pqproxy version                          print version information

Signals: SIGHUP reloads certificates, SIGTERM/SIGINT shut down gracefully.

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Fprintf(stdout, "pqproxy %s (%s, %s/%s)\n", version.String(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
			if err := proxy.SelfTestPQ(); err != nil {
				fmt.Fprintf(stdout, "post-quantum key exchange: UNAVAILABLE (%v)\n", err)
			} else {
				fmt.Fprintln(stdout, "post-quantum key exchange: X25519MLKEM768 available")
			}
			return 0
		case "check":
			return check(args[1:], stdout, stderr)
		case "run":
			args = args[1:]
		case "help", "-h", "-help", "--help":
			fs, _ := newRunFlags(stderr)
			fs.SetOutput(stdout)
			fs.Usage()
			return 0
		}
	}
	return serve(args, stderr)
}

type runFlags struct {
	configPath    string
	listen        string
	upstream      string
	mode          string
	cert          string
	key           string
	selfSigned    bool
	pqMode        string
	minTLS        string
	clientCA      string
	proxyProtocol bool
	preserveHost  bool
	admin         string
	logFormat     string
	logLevel      string
}

func newRunFlags(stderr io.Writer) (*flag.FlagSet, *runFlags) {
	f := &runFlags{}
	fs := flag.NewFlagSet("pqproxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&f.configPath, "config", "", "path to the JSON configuration file")
	fs.StringVar(&f.listen, "listen", "", "quick start: listen address, e.g. :8443")
	fs.StringVar(&f.upstream, "upstream", "", "quick start: upstream, http(s)://host:port for http mode or host:port for tcp mode")
	fs.StringVar(&f.mode, "mode", config.ModeHTTP, "quick start: http or tcp")
	fs.StringVar(&f.cert, "cert", "", "quick start: PEM certificate chain file")
	fs.StringVar(&f.key, "key", "", "quick start: PEM private key file")
	fs.BoolVar(&f.selfSigned, "selfsigned", false, "quick start: use an in-memory self-signed certificate (DEVELOPMENT ONLY)")
	fs.StringVar(&f.pqMode, "pq-mode", config.PQPrefer, "quick start: prefer or require")
	fs.StringVar(&f.minTLS, "min-tls", config.TLS13, "quick start: minimum TLS version, 1.3 or 1.2 (1.2 clients do NOT get post-quantum key exchange)")
	fs.StringVar(&f.clientCA, "client-ca", "", "quick start: require client certificates signed by this PEM CA file (mutual TLS)")
	fs.BoolVar(&f.proxyProtocol, "proxy-protocol", false, "quick start, tcp mode: send a PROXY protocol v1 header to the upstream")
	fs.BoolVar(&f.preserveHost, "preserve-host", false, "quick start, http mode: forward the client's Host header instead of the upstream host")
	fs.StringVar(&f.admin, "admin", config.DefaultAdminListen, "quick start: admin listen address for /healthz, /readyz, /metrics, or \"off\"")
	fs.StringVar(&f.logFormat, "log-format", "text", "quick start: text or json")
	fs.StringVar(&f.logLevel, "log-level", "info", "quick start: debug, info, warn or error")
	return fs, f
}

// quickStartFlags are the flags that are only valid without -config.
var quickStartFlags = map[string]bool{
	"listen": true, "upstream": true, "mode": true, "cert": true, "key": true, "selfsigned": true,
	"pq-mode": true, "min-tls": true, "client-ca": true, "proxy-protocol": true, "preserve-host": true,
	"admin": true, "log-format": true, "log-level": true,
}

func loadFromFlags(args []string, stderr io.Writer) (*config.Config, int) {
	fs, f := newRunFlags(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0
		}
		return nil, 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "pqproxy: unexpected argument %q\n", fs.Arg(0))
		return nil, 2
	}
	if f.configPath != "" {
		var conflict []string
		fs.Visit(func(fl *flag.Flag) {
			if quickStartFlags[fl.Name] {
				conflict = append(conflict, "-"+fl.Name)
			}
		})
		if len(conflict) > 0 {
			fmt.Fprintf(stderr, "pqproxy: %v cannot be combined with -config; put these settings in the configuration file\n", conflict)
			return nil, 2
		}
		cfg, err := config.Load(f.configPath)
		if err != nil {
			fmt.Fprintf(stderr, "pqproxy: invalid configuration:\n%v\n", err)
			return nil, 1
		}
		return cfg, -1
	}
	if f.listen == "" && f.upstream == "" {
		fs.Usage()
		return nil, 2
	}
	cfg, err := quickStartConfig(f)
	if err != nil {
		fmt.Fprintf(stderr, "pqproxy: invalid flags:\n%v\n", err)
		return nil, 2
	}
	return cfg, -1
}

func quickStartConfig(f *runFlags) (*config.Config, error) {
	if f.selfSigned && (f.cert != "" || f.key != "") {
		return nil, errors.New("-selfsigned cannot be combined with -cert/-key")
	}
	if !f.selfSigned && (f.cert == "" || f.key == "") {
		return nil, errors.New("-cert and -key are required (or use -selfsigned for a development trial)")
	}
	l := config.Listener{
		Name:     "default",
		Mode:     f.mode,
		Listen:   f.listen,
		Upstream: f.upstream,
		TLS: config.TLS{
			MinVersion:    f.minTLS,
			PQMode:        f.pqMode,
			ClientCAFile:  f.clientCA,
			SelfSignedDev: f.selfSigned,
		},
	}
	if !f.selfSigned {
		l.TLS.Certificates = []config.CertPair{{CertFile: f.cert, KeyFile: f.key}}
	}
	switch f.mode {
	case config.ModeTCP:
		l.TCP = &config.TCPOptions{ProxyProtocol: f.proxyProtocol}
		if f.preserveHost {
			return nil, errors.New("-preserve-host is only valid in http mode")
		}
	case config.ModeHTTP:
		l.HTTP = &config.HTTPOptions{PreserveHost: f.preserveHost}
		if f.proxyProtocol {
			return nil, errors.New("-proxy-protocol is only valid in tcp mode")
		}
	}
	cfg := &config.Config{
		Log:       config.Log{Level: f.logLevel, Format: f.logFormat},
		Listeners: []config.Listener{l},
	}
	if f.admin == "off" {
		cfg.Admin.Disabled = true
	} else {
		cfg.Admin.Listen = f.admin
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func newLogger(cfg config.Log, w io.Writer) *slog.Logger {
	var level slog.Level
	_ = level.UnmarshalText([]byte(cfg.Level))
	opts := &slog.HandlerOptions{Level: level}
	if cfg.Format == "json" {
		return slog.New(slog.NewJSONHandler(w, opts))
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

func serve(args []string, stderr io.Writer) int {
	cfg, code := loadFromFlags(args, stderr)
	if cfg == nil {
		return code
	}
	logger := newLogger(cfg.Log, stderr)
	logger.Info("starting pqproxy", "version", version.String(), "go", runtime.Version())
	for _, w := range cfg.Warnings() {
		logger.Warn(w)
	}
	for _, l := range cfg.Listeners {
		if l.TLS.SelfSignedDev {
			logger.Warn("USING AN IN-MEMORY SELF-SIGNED CERTIFICATE: FOR DEVELOPMENT AND TESTING ONLY, NEVER IN PRODUCTION",
				"listener", l.Name, "names", proxy.SelfSignedHosts)
		}
	}

	// Register signals first so an early SIGHUP does not terminate the process.
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigs)

	srv, err := proxy.New(cfg, logger)
	if err != nil {
		logger.Error("startup failed", "error", err)
		return 1
	}
	if err := srv.Start(); err != nil {
		logger.Error("startup failed", "error", err)
		return 1
	}

	exit := 0
loop:
	for {
		select {
		case sig := <-sigs:
			if sig == syscall.SIGHUP {
				logger.Info("SIGHUP received: reloading certificates")
				srv.ReloadCertificates()
				continue
			}
			logger.Info("signal received", "signal", sig.String())
			break loop
		case err := <-srv.Errors():
			logger.Error("listener failed", "error", err)
			exit = 1
			break loop
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout.D())
	defer cancel()
	go func() {
		// A second SIGTERM/SIGINT skips the drain.
		for sig := range sigs {
			if sig != syscall.SIGHUP {
				logger.Warn("second signal received: closing connections now")
				cancel()
				return
			}
		}
	}()
	srv.Shutdown(ctx)
	return exit
}

func check(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqproxy check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "path to the JSON configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: pqproxy check -config pqproxy.json")
		return 2
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(stderr, "invalid configuration:\n%v\n", err)
		return 1
	}
	// Load certificates and CA files exactly as at startup, without binding.
	srv, err := proxy.New(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		fmt.Fprintf(stderr, "invalid configuration:\n%v\n", err)
		return 1
	}
	for _, w := range cfg.Warnings() {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	issues, expired := srv.CertificateIssues()
	for _, is := range issues {
		fmt.Fprintf(stdout, "warning: %s\n", is)
	}
	if expired {
		fmt.Fprintln(stderr, "error: at least one certificate has expired; clients will reject it")
		return 1
	}
	fmt.Fprintf(stdout, "configuration OK: %d listener(s)\n", len(cfg.Listeners))
	return 0
}
