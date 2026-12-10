package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

type seenRequest struct {
	host    string
	headers http.Header
	path    string
}

// recordingUpstream records the last request it received.
func recordingUpstream(t *testing.T) (*httptest.Server, func() seenRequest) {
	t.Helper()
	var mu sync.Mutex
	var last seenRequest
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = seenRequest{host: r.Host, headers: r.Header.Clone(), path: r.URL.RequestURI()}
		mu.Unlock()
		w.Header().Set("Connection", "X-Upstream-Hop")
		w.Header().Set("X-Upstream-Hop", "secret")
		fmt.Fprint(w, "hello from upstream")
	}))
	t.Cleanup(up.Close)
	return up, func() seenRequest { mu.Lock(); defer mu.Unlock(); return last }
}

// (a) A client offering X25519MLKEM768 negotiates it through the proxy over
// HTTP/2 and HTTP/1.1, and the upstream receives correct forwarded headers.
func TestPQHandshakeAndForwardedHeaders(t *testing.T) {
	up, seen := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL))
	addr := f.addr("web")

	for _, h2 := range []bool{true, false} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			c := f.httpClient(f.clientTLS(tls.X25519MLKEM768), h2)
			req, _ := http.NewRequest("GET", "https://"+addr+"/some/path?q=1", nil)
			req.Host = "app.example.test"
			req.Header.Set("X-Forwarded-For", "203.0.113.66")  // spoof attempt
			req.Header.Set("X-Forwarded-Host", "evil.example") // spoof attempt
			req.Header.Set("Forwarded", "for=203.0.113.66")    // spoof attempt
			if !h2 {                                           // HTTP/2 has no Connection header
				req.Header.Set("Connection", "X-Hop-Secret") // hop-by-hop nomination
				req.Header.Set("X-Hop-Secret", "must-not-be-forwarded")
			}
			req.Header.Set("Proxy-Authorization", "Basic Zm9vOmJhcg==") // hop-by-hop
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || string(body) != "hello from upstream" {
				t.Fatalf("status %d body %q", resp.StatusCode, body)
			}
			if resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("negotiated group %v, want X25519MLKEM768", resp.TLS.CurveID)
			}
			if resp.TLS.Version != tls.VersionTLS13 {
				t.Fatalf("version %x", resp.TLS.Version)
			}
			wantProto := "HTTP/1.1"
			if h2 {
				wantProto = "HTTP/2.0"
			}
			if resp.Proto != wantProto {
				t.Fatalf("proto %s, want %s", resp.Proto, wantProto)
			}
			if resp.Header.Get("X-Upstream-Hop") != "" {
				t.Fatal("upstream hop-by-hop response header leaked to client")
			}
			if resp.Header.Get("Strict-Transport-Security") != "" {
				t.Fatal("HSTS must be off by default")
			}

			s := seen()
			if got := s.headers.Get("X-Forwarded-For"); got != "127.0.0.1" {
				t.Errorf("X-Forwarded-For = %q, want 127.0.0.1 (client value must be discarded)", got)
			}
			if got := s.headers.Get("X-Forwarded-Proto"); got != "https" {
				t.Errorf("X-Forwarded-Proto = %q", got)
			}
			if got := s.headers.Get("X-Forwarded-Host"); got != "app.example.test" {
				t.Errorf("X-Forwarded-Host = %q", got)
			}
			if s.headers.Get("Forwarded") != "" {
				t.Error("client Forwarded header was passed through")
			}
			if s.headers.Get("X-Hop-Secret") != "" || s.headers.Get("Proxy-Authorization") != "" {
				t.Error("hop-by-hop request header was forwarded")
			}
			if s.path != "/some/path?q=1" {
				t.Errorf("path %q", s.path)
			}
			if !strings.HasPrefix(s.host, "127.0.0.1:") {
				t.Errorf("upstream Host = %q, want the upstream address when preserve_host is false", s.host)
			}
		})
	}

	// A default Go client (no explicit preferences) also gets the hybrid group.
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: f.ca.pool, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if g := conn.ConnectionState().CurveID; g != tls.X25519MLKEM768 {
		t.Fatalf("default client negotiated %v", g)
	}
}

func TestPreserveHostAndHSTS(t *testing.T) {
	up, seen := recordingUpstream(t)
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{PreserveHost: true, HSTS: config.HSTS{Enabled: true, MaxAge: config.DurationPtr(time.Hour), IncludeSubdomains: true}}
	f := startFixture(t, l)
	c := f.httpClient(f.clientTLS(), false)
	req, _ := http.NewRequest("GET", "https://"+f.addr("web")+"/", nil)
	req.Host = "legacy.example.test"
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Strict-Transport-Security"); got != "max-age=3600; includeSubDomains" {
		t.Fatalf("HSTS = %q", got)
	}
	if s := seen(); s.host != "legacy.example.test" {
		t.Fatalf("upstream Host = %q", s.host)
	}
}

// (b) A classical-only client succeeds in prefer mode and fails in require
// mode.
func TestClassicalClientPreferVsRequire(t *testing.T) {
	up, _ := recordingUpstream(t)

	t.Run("prefer", func(t *testing.T) {
		f := startFixture(t, httpListener(up.URL))
		c := f.httpClient(f.clientTLS(tls.X25519), false)
		resp, err := c.Get("https://" + f.addr("web") + "/")
		if err != nil {
			t.Fatalf("classical client must connect in prefer mode: %v", err)
		}
		resp.Body.Close()
		if resp.TLS.CurveID != tls.X25519 {
			t.Fatalf("group %v", resp.TLS.CurveID)
		}
		eventually(t, 2*time.Second, func() bool {
			return f.srv.Metrics().Handshakes.Value("web", "X25519", "false") == 1
		}, "classical handshake metric")
	})

	t.Run("require", func(t *testing.T) {
		l := httpListener(up.URL)
		l.TLS.PQMode = config.PQRequire
		f := startFixture(t, l)

		for _, curves := range [][]tls.CurveID{{tls.X25519}, {tls.CurveP256}, {tls.X25519, tls.CurveP256, tls.CurveP384}} {
			conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS(curves...))
			if err == nil {
				conn.Close()
				t.Fatalf("classical client %v connected in require mode", curves)
			}
		}
		eventually(t, 2*time.Second, func() bool {
			return f.srv.Metrics().HandshakeFailures.Value("web", "no_shared_group") == 3
		}, "no_shared_group failures")

		// A PQ-capable client still works.
		c := f.httpClient(f.clientTLS(tls.X25519MLKEM768, tls.X25519), true)
		resp, err := c.Get("https://" + f.addr("web") + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.TLS.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("group %v", resp.TLS.CurveID)
		}
		// TLS 1.2 is always refused in require mode.
		cfg := f.clientTLS()
		cfg.MaxVersion = tls.VersionTLS12
		if conn, err := tls.Dial("tcp", f.addr("web"), cfg); err == nil {
			conn.Close()
			t.Fatal("TLS 1.2 client connected in require mode")
		}
	})
}

// (c) TLS 1.2 clients are rejected by default and accepted (without PQ) only
// with min_version 1.2.
func TestTLS12(t *testing.T) {
	up, _ := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL))
	cfg := f.clientTLS()
	cfg.MaxVersion = tls.VersionTLS12
	if conn, err := tls.Dial("tcp", f.addr("web"), cfg); err == nil {
		conn.Close()
		t.Fatal("TLS 1.2 client connected with default policy")
	}
	eventually(t, 2*time.Second, func() bool {
		return f.srv.Metrics().HandshakeFailures.Value("web", "version") == 1
	}, "version failure metric")

	l := httpListener(up.URL)
	l.TLS.MinVersion = config.TLS12
	f2 := startFixture(t, l)
	cfg = f2.clientTLS()
	cfg.MaxVersion = tls.VersionTLS12
	conn, err := tls.Dial("tcp", f2.addr("web"), cfg)
	if err != nil {
		t.Fatalf("TLS 1.2 with min_version 1.2: %v", err)
	}
	st := conn.ConnectionState()
	conn.Close()
	if st.Version != tls.VersionTLS12 || IsPostQuantum(st.CurveID) {
		t.Fatalf("version %x group %v", st.Version, st.CurveID)
	}
}

// echoServer echoes bytes; if proxyHdr is non-nil the first line read is sent
// to it.
func echoServer(t *testing.T, proxyHdr chan<- string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				if proxyHdr != nil {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					proxyHdr <- line
				}
				_, _ = io.Copy(c, br)
			}(c)
		}
	}()
	return ln
}

// (d) tcp mode echoes bytes through the TLS tunnel, with half-close.
func TestTCPModeEcho(t *testing.T) {
	ln := echoServer(t, nil)
	f := startFixture(t, tcpListener(ln.Addr().String()))
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS(tls.X25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.ConnectionState().CurveID != tls.X25519MLKEM768 {
		t.Fatal("tcp mode did not negotiate the hybrid group")
	}
	if conn.ConnectionState().NegotiatedProtocol != "" {
		t.Fatal("tcp mode must not negotiate ALPN")
	}
	payload := strings.Repeat("legacy-protocol-bytes\x00\x01\xff", 10000)
	go func() {
		_, _ = io.WriteString(conn, payload)
		_ = conn.CloseWrite()
	}()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
}

func TestTCPModeProxyProtocol(t *testing.T) {
	hdr := make(chan string, 1)
	ln := echoServer(t, hdr)
	l := tcpListener(ln.Addr().String())
	l.TCP = &config.TCPOptions{ProxyProtocol: true}
	f := startFixture(t, l)
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
	line := <-hdr
	_, proxyPort, _ := net.SplitHostPort(f.addr("raw"))
	_, clientPort, _ := net.SplitHostPort(conn.LocalAddr().String())
	want := fmt.Sprintf("PROXY TCP4 127.0.0.1 127.0.0.1 %s %s\r\n", clientPort, proxyPort)
	if line != want {
		t.Fatalf("PROXY header %q, want %q", line, want)
	}
}

func TestTCPModeUpstreamDown(t *testing.T) {
	dead := deadAddr(t)
	f := startFixture(t, tcpListener(dead))
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the connection to be closed")
	}
	eventually(t, 2*time.Second, func() bool { return f.srv.Metrics().UpstreamErrors.Value("raw") == 1 }, "upstream error metric")
}

// (e) WebSocket-style Upgrade requests pass through and become a raw
// bidirectional stream.
func TestWebSocketUpgradePassthrough(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") ||
			!strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return
		}
		if r.Header.Get("Sec-WebSocket-Key") != "dGhlIHNhbXBsZSBub25jZQ==" {
			http.Error(w, "missing key", http.StatusBadRequest)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw) // echo frames
	}))
	defer up.Close()

	f := startFixture(t, httpListener(up.URL))
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS(tls.X25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal("missing Sec-WebSocket-Accept")
	}
	for _, msg := range []string{"frame-1", "frame-2\x00binary"} {
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != msg {
			t.Fatalf("echo %q %v", buf, err)
		}
	}
}

func servedSerial(t *testing.T, f *fixture) string {
	t.Helper()
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// (f) Hot reload swaps the served certificate; (g) a bad reload keeps the
// old certificate serving.
func TestCertificateHotReload(t *testing.T) {
	up, _ := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL))
	if got := servedSerial(t, f); got != f.serial.String() {
		t.Fatalf("initial serial %s, want %s", got, f.serial)
	}

	// (f) New valid certificate, reloaded as on SIGHUP.
	certPEM, keyPEM, serial2 := f.ca.issue(t, "localhost", []string{"localhost"}, false)
	writePair(t, f.dir, "server", certPEM, keyPEM)
	f.srv.ReloadCertificates()
	if got := servedSerial(t, f); got != serial2.String() {
		t.Fatalf("after reload serial %s, want %s", got, serial2)
	}

	// (g) Broken certificate: the previous one keeps serving.
	if err := os.WriteFile(f.pair.CertFile, []byte("-----BEGIN CERTIFICATE-----\nnot a cert\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.srv.ReloadCertificates()
	if got := servedSerial(t, f); got != serial2.String() {
		t.Fatalf("after bad reload serial %s, want the previous %s", got, serial2)
	}
	// Mismatched key: also rejected.
	_, otherKey, _ := f.ca.issue(t, "localhost", []string{"localhost"}, false)
	writePair(t, f.dir, "server", certPEM, otherKey)
	f.srv.ReloadCertificates()
	if got := servedSerial(t, f); got != serial2.String() {
		t.Fatalf("after mismatched-key reload serial %s", got)
	}
	m := f.srv.Metrics().CertReloads
	if m.Value("web", "success") != 1 || m.Value("web", "failure") != 2 {
		t.Fatalf("reload metrics success=%v failure=%v", m.Value("web", "success"), m.Value("web", "failure"))
	}
}

func TestSNICertificateSelection(t *testing.T) {
	up, _ := recordingUpstream(t)
	ca := newTestCA(t, "sni CA")
	dir := t.TempDir()
	ca1, ka1, sa := ca.issue(t, "a", []string{"a.example.test"}, false)
	ca2, ka2, sb := ca.issue(t, "b", []string{"b.example.test", "*.wild.example.test"}, false)
	l := httpListener(up.URL)
	l.TLS.Certificates = []config.CertPair{writePair(t, dir, "a", ca1, ka1), writePair(t, dir, "b", ca2, ka2)}
	f := startFixture(t, l)
	for name, want := range map[string]string{
		"a.example.test":      sa.String(),
		"b.example.test":      sb.String(),
		"x.wild.example.test": sb.String(),
	} {
		conn, err := tls.Dial("tcp", f.addr("web"), &tls.Config{RootCAs: ca.pool, ServerName: name})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
		conn.Close()
		if got != want {
			t.Errorf("%s: serial %s, want %s", name, got, want)
		}
	}
	// Unknown SNI falls back to the first certificate.
	conn, err := tls.Dial("tcp", f.addr("web"), &tls.Config{RootCAs: ca.pool, ServerName: "unknown.example.test", InsecureSkipVerify: true}) // test only: inspect the served cert
	if err != nil {
		t.Fatal(err)
	}
	if got := conn.ConnectionState().PeerCertificates[0].SerialNumber.String(); got != sa.String() {
		t.Errorf("unknown SNI: serial %s, want first cert %s", got, sa)
	}
	conn.Close()
}

func TestMutualTLS(t *testing.T) {
	up, _ := recordingUpstream(t)
	clientCA := newTestCA(t, "client CA")
	dir := t.TempDir()
	caFile := dir + "/clients.pem"
	if err := os.WriteFile(caFile, clientCA.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	l := httpListener(up.URL)
	l.TLS.ClientCAFile = caFile
	f := startFixture(t, l)

	// No client certificate: rejected.
	c := f.httpClient(f.clientTLS(), false)
	if resp, err := c.Get("https://" + f.addr("web") + "/"); err == nil {
		resp.Body.Close()
		t.Fatal("request without client certificate succeeded")
	}
	// Certificate from another CA: rejected.
	other := newTestCA(t, "other CA")
	cp, kp, _ := other.issue(t, "intruder", nil, true)
	bad, _ := tls.X509KeyPair(cp, kp)
	tc := f.clientTLS()
	tc.Certificates = []tls.Certificate{bad}
	if resp, err := f.httpClient(tc, false).Get("https://" + f.addr("web") + "/"); err == nil {
		resp.Body.Close()
		t.Fatal("request with untrusted client certificate succeeded")
	}
	// Valid client certificate: accepted.
	cp, kp, _ = clientCA.issue(t, "service-a", nil, true)
	good, _ := tls.X509KeyPair(cp, kp)
	tc = f.clientTLS()
	tc.Certificates = []tls.Certificate{good}
	resp, err := f.httpClient(tc, false).Get("https://" + f.addr("web") + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestUpstreamHTTPSVerification(t *testing.T) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "tls upstream")
	}))
	up.Config.ErrorLog = log.New(io.Discard, "", 0) // expected "bad certificate" noise
	up.StartTLS()
	defer up.Close()
	dir := t.TempDir()
	caFile := dir + "/up.pem"
	upCert := up.Certificate()
	if err := os.WriteFile(caFile, pemCert(upCert.Raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without the CA the upstream certificate is not trusted: 502.
	f := startFixture(t, httpListener(up.URL))
	resp, err := f.httpClient(f.clientTLS(), false).Get("https://" + f.addr("web") + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("untrusted upstream: status %d, want 502", resp.StatusCode)
	}
	eventually(t, time.Second, func() bool { return f.srv.Metrics().UpstreamErrors.Value("web") == 1 }, "upstream error metric")

	// With the CA configured it works.
	l := httpListener(up.URL)
	l.UpstreamTLS = &config.UpstreamTLS{CAFile: caFile}
	f2 := startFixture(t, l)
	resp, err = f2.httpClient(f2.clientTLS(), false).Get("https://" + f2.addr("web") + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "tls upstream" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
}

// (h) Metrics reflect a PQ handshake.
func TestMetricsReflectPQHandshake(t *testing.T) {
	up, _ := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL))
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS(tls.X25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	// The gauge rises at accept time, but the handshake counter only after
	// the server has processed the client's Finished, which tls.Dial does
	// not wait for: wait for both before scraping.
	eventually(t, 2*time.Second, func() bool {
		text := f.metricsText()
		return strings.Contains(text, `pqproxy_active_connections{listener="web"} 1`) &&
			strings.Contains(text, `pqproxy_tls_handshakes_total{listener="web",group="X25519MLKEM768",pq="true"} 1`)
	}, "active connection gauge = 1 and the PQ handshake counted")
	text := f.metricsText()
	for _, want := range []string{
		`pqproxy_tls_handshakes_total{listener="web",group="X25519MLKEM768",pq="true"} 1`,
		"# TYPE pqproxy_tls_handshakes_total counter",
		"# TYPE pqproxy_active_connections gauge",
		"pqproxy_ready 1",
		"pqproxy_build_info{",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics missing %q\n%s", want, text)
		}
	}
	conn.Close()
	eventually(t, 2*time.Second, func() bool {
		return strings.Contains(f.metricsText(), `pqproxy_active_connections{listener="web"} 0`)
	}, "active connection gauge back to 0")

	for path, want := range map[string]int{"/healthz": 200, "/readyz": 200, "/": 404, "/debug/pprof/": 404} {
		resp, err := http.Get("http://" + f.srv.AdminAddr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("admin %s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	// The admin endpoints are not served on the public listener.
	resp, err := f.httpClient(f.clientTLS(), false).Get("https://" + f.addr("web") + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(b), "pqproxy_") {
		t.Fatal("metrics exposed on the public listener")
	}
}

func TestHandshakeTimeoutSlowloris(t *testing.T) {
	up, _ := recordingUpstream(t)
	l := httpListener(up.URL)
	l.HandshakeTimeout = config.Duration(200 * time.Millisecond)
	f := startFixture(t, l)
	conn, err := net.Dial("tcp", f.addr("web"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{0x16, 0x03}) // start of a record, then stall
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = io.ReadAll(conn)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("stalled handshake held for %s (err %v)", elapsed, err)
	}
	eventually(t, 2*time.Second, func() bool { return f.srv.Metrics().HandshakeFailures.Value("web", "timeout") == 1 }, "timeout metric")
}

func TestConnectionLimit(t *testing.T) {
	ln := echoServer(t, nil)
	l := tcpListener(ln.Addr().String())
	l.MaxConnections = 1
	f := startFixture(t, l)
	first, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	// A second connection is not served while the first is open.
	d := &net.Dialer{Timeout: time.Second}
	cfg := f.clientTLS()
	raw, err := d.Dial("tcp", f.addr("raw"))
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(300 * time.Millisecond))
	second := tls.Client(raw, cfg)
	if err := second.Handshake(); err == nil {
		t.Fatal("second connection completed a handshake beyond max_connections")
	}
	second.Close()
	first.Close()
	// After the first closes, a new connection is served.
	eventually(t, 3*time.Second, func() bool {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", f.addr("raw"), cfg)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, "connection after slot freed")
}

// (i) Graceful shutdown: readiness flips, new connections are refused,
// in-flight requests complete.
func TestGracefulShutdown(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		fmt.Fprint(w, "finished")
	}))
	defer up.Close()

	cfg := &config.Config{Listeners: []config.Listener{httpListener(up.URL)}}
	f := startFixtureCfg(t, cfg)
	addr := f.addr("web")
	admin := f.srv.AdminAddr().String()

	type result struct {
		body string
		err  error
	}
	res := make(chan result, 1)
	go func() {
		resp, err := f.httpClient(f.clientTLS(), true).Get("https://" + addr + "/slow")
		if err != nil {
			res <- result{err: err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		res <- result{body: string(b)}
	}()
	<-started

	done := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		f.srv.Shutdown(ctx)
		close(done)
	}()

	eventually(t, 2*time.Second, func() bool {
		resp, err := http.Get("http://" + admin + "/readyz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusServiceUnavailable
	}, "readyz returns 503 during drain")
	eventually(t, 2*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			return true
		}
		c.Close()
		return false
	}, "new connections refused during drain")

	select {
	case <-done:
		t.Fatal("shutdown returned while a request was in flight")
	default:
	}
	close(release)
	r := <-res
	if r.err != nil || r.body != "finished" {
		t.Fatalf("in-flight request: %q %v", r.body, r.err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish after the request completed")
	}
}

func TestShutdownDeadlineClosesStreams(t *testing.T) {
	ln := echoServer(t, nil)
	f := startFixture(t, tcpListener(ln.Addr().String()))
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	f.srv.Shutdown(ctx)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("shutdown took %s", elapsed)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || (errors.As(err, &ne) && ne.Timeout()) {
		t.Fatalf("idle stream was not closed at the shutdown deadline: %v", err)
	}
}

func TestStartFailsOnBusyPort(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := &config.Config{Admin: config.Admin{Disabled: true}, Listeners: []config.Listener{
		{Name: "a", Mode: config.ModeHTTP, Listen: "127.0.0.1:0", Upstream: "http://127.0.0.1:1",
			TLS: config.TLS{SelfSignedDev: true}},
		{Name: "b", Mode: config.ModeHTTP, Listen: busy.Addr().String(), Upstream: "http://127.0.0.1:1",
			TLS: config.TLS{SelfSignedDev: true}},
	}}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv, err := New(cfg, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err == nil {
		t.Fatal("Start succeeded on a busy port")
	}
}

func TestSelfSignedDevListener(t *testing.T) {
	up, _ := recordingUpstream(t)
	l := httpListener(up.URL)
	l.TLS.SelfSignedDev = true
	f := startFixture(t, l)
	conn, err := tls.Dial("tcp", f.addr("web"), &tls.Config{InsecureSkipVerify: true}) // test only: dev cert is untrusted
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if st.CurveID != tls.X25519MLKEM768 || !strings.Contains(st.PeerCertificates[0].Subject.String(), "development") {
		t.Fatalf("group %v subject %s", st.CurveID, st.PeerCertificates[0].Subject)
	}
}

// The proxy is not an open forward proxy: absolute-form request targets and
// CONNECT are always sent to the configured upstream.
func TestNotAnOpenProxy(t *testing.T) {
	up, seen := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL))
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, "GET http://internal.example.invalid:9999/admin HTTP/1.1\r\nHost: internal.example.invalid:9999\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	s := seen()
	if s.path != "/admin" || !strings.HasPrefix(s.host, "127.0.0.1:") {
		t.Fatalf("request escaped to %q %q", s.host, s.path)
	}
}

// Ambiguous framing is rejected by net/http. (A request with both
// Content-Length and Transfer-Encoding is accepted per RFC 9112 6.3 with
// Transfer-Encoding taking precedence; the proxy re-frames every request it
// sends upstream, so the upstream never sees conflicting headers.)
func TestSmugglingRejected(t *testing.T) {
	up, _ := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL))
	for name, raw := range map[string]string{
		"double CL":     "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde",
		"bad TE":        "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n",
		"header space":  "GET / HTTP/1.1\r\nHost: x\r\nX-Bad : y\r\n\r\n",
		"bare LF value": "GET / HTTP/1.1\r\nHost: x\r\nX-A: a\rX-B: b\r\n\r\n",
		"no host":       "GET / HTTP/1.1\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.WriteString(conn, raw)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				return // connection closed: rejected
			}
			resp.Body.Close()
			if resp.StatusCode < 400 {
				t.Fatalf("status %d, want a 4xx/5xx rejection", resp.StatusCode)
			}
		})
	}
}
