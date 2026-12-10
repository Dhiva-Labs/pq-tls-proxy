package proxy

// Regression tests for the findings of the pre-release security review.

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/certs"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

// rawExchange sends raw bytes over a TLS connection to the listener and
// reads one HTTP response.
func rawExchange(t *testing.T, f *fixture, listener, raw string) (*http.Response, string, error) {
	t.Helper()
	conn, err := tls.Dial("tcp", f.addr(listener), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		return nil, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return nil, "", err
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b), nil
}

// upgradeUpstream switches protocols whenever it receives an Upgrade header
// (echoing the requested protocol, or answering with forceProto) and records
// what it saw.
func upgradeUpstream(t *testing.T, forceProto string) (*httptest.Server, func() http.Header) {
	var mu sync.Mutex
	var seen http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = r.Header.Clone()
		mu.Unlock()
		proto := r.Header.Get("Upgrade")
		if proto == "" {
			fmt.Fprint(w, "plain")
			return
		}
		if forceProto != "" {
			proto = forceProto
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", proto)
		_ = brw.Flush()
		_, _ = io.Copy(conn, brw)
	}))
	t.Cleanup(up.Close)
	return up, func() http.Header { mu.Lock(); defer mu.Unlock(); return seen }
}

// Finding: any Upgrade (notably h2c) was tunnelled to the upstream.
func TestH2CUpgradeIsNotTunnelled(t *testing.T) {
	up, seen := upgradeUpstream(t, "")
	f := startFixture(t, httpListener(up.URL))
	resp, body, err := rawExchange(t, f, "web", "GET / HTTP/1.1\r\nHost: localhost\r\n"+
		"Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || body != "plain" {
		t.Fatalf("h2c upgrade: status %d body %q (must be proxied as a plain request)", resp.StatusCode, body)
	}
	h := seen()
	if h.Get("Upgrade") != "" || h.Get("Http2-Settings") != "" || strings.Contains(strings.ToLower(h.Get("Connection")), "upgrade") {
		t.Fatalf("upgrade headers reached the upstream: %v", h)
	}

	// WebSocket is still allowed by default.
	resp, _, err = rawExchange(t, f, "web", "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket upgrade: %v %v", resp, err)
	}
}

func TestUpstreamSwitchingToDisallowedProtocolIsRefused(t *testing.T) {
	up, _ := upgradeUpstream(t, "h2c") // answers a websocket request with h2c
	f := startFixture(t, httpListener(up.URL))
	resp, _, err := rawExchange(t, f, "web", "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		t.Fatal("proxy relayed a 101 to a disallowed protocol")
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
}

func TestAllowedUpgradesEmptyDisablesWebSocket(t *testing.T) {
	up, seen := upgradeUpstream(t, "")
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{AllowedUpgrades: []string{}}
	f := startFixture(t, l)
	resp, body, err := rawExchange(t, f, "web", "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if err != nil || resp.StatusCode != 200 || body != "plain" || seen().Get("Upgrade") != "" {
		t.Fatalf("upgrade not stripped: %v %q %v", resp, body, err)
	}
}

// Finding: only Forwarded and X-Forwarded-For/-Host/-Proto were stripped.
func TestClientIdentityHeadersStripped(t *testing.T) {
	up, seen := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL))
	spoofed := []string{"X-Forwarded-Port", "X-Forwarded-Prefix", "X-Forwarded-Ssl", "X-Forwarded-Scheme",
		"X-Forwarded-Server", "X-Real-IP", "X-Client-IP", "True-Client-IP", "X-Cluster-Client-IP",
		"X-Original-Forwarded-For", "X-Original-URL", "X-Rewrite-URL", "Front-End-Https", "HTTP2-Settings"}
	req, _ := http.NewRequest("GET", "https://"+f.addr("web")+"/", nil)
	for _, h := range spoofed {
		req.Header.Set(h, "spoofed")
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := f.httpClient(f.clientTLS(), false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	s := seen()
	for _, h := range spoofed {
		if v := s.headers.Get(h); v != "" {
			t.Errorf("%s reached the upstream: %q", h, v)
		}
	}
	if s.headers.Get("X-Forwarded-For") != "127.0.0.1" || s.headers.Get("X-Forwarded-Proto") != "https" ||
		s.headers.Get("X-Forwarded-Host") == "" {
		t.Errorf("own forwarding headers not set: %v", s.headers)
	}
	if s.headers.Get("X-Custom-App") != "" {
		t.Error("unexpected")
	}
}

// Finding: no upstream response-header timeout; a hung upstream must give 504.
func TestHungUpstreamGives504(t *testing.T) {
	hung, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hung.Close()
	go func() {
		for {
			c, err := hung.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(io.Discard, c) }() // read, never answer
		}
	}()
	l := httpListener("http://" + hung.Addr().String())
	l.HTTP = &config.HTTPOptions{UpstreamResponseHeaderTimeout: config.DurationPtr(300 * time.Millisecond)}
	f := startFixture(t, l)
	start := time.Now()
	resp, err := f.httpClient(f.clientTLS(), false).Get("https://" + f.addr("web") + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout || time.Since(start) > 5*time.Second {
		t.Fatalf("status %d after %s, want 504 quickly", resp.StatusCode, time.Since(start))
	}
	eventually(t, time.Second, func() bool { return f.srv.Metrics().UpstreamErrors.Value("web") == 1 }, "upstream error metric")
}

// blockingUpstream holds every request until release is closed and tracks
// the peak number of concurrent requests.
func blockingUpstream(t *testing.T) (up *httptest.Server, inFlight, peak *atomic.Int64, release chan struct{}) {
	inFlight, peak = new(atomic.Int64), new(atomic.Int64)
	release = make(chan struct{})
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		// Headers go out at once (so upstream_response_header_timeout does
		// not apply); the body is held until release.
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		fmt.Fprint(w, "done")
	}))
	t.Cleanup(up.Close)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	return
}

// Finding: max_connections did not bound upstream concurrency.
func TestMaxUpstreamConnections(t *testing.T) {
	up, inFlight, peak, release := blockingUpstream(t)
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{MaxUpstreamConnections: config.IntPtr(2),
		UpstreamResponseHeaderTimeout: config.DurationPtr(400 * time.Millisecond)}
	f := startFixture(t, l)
	c := f.httpClient(f.clientTLS(), true)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp, err := c.Get("https://" + f.addr("web") + "/"); err == nil {
				_, _ = io.ReadAll(resp.Body) // held until release
				resp.Body.Close()
			}
		}()
	}
	eventually(t, 3*time.Second, func() bool { return inFlight.Load() == 2 }, "two requests in flight")
	resp, err := c.Get("https://" + f.addr("web") + "/third")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("third request: status %d, want 503", resp.StatusCode)
	}
	close(release)
	wg.Wait()
	if peak.Load() > 2 {
		t.Fatalf("upstream saw %d concurrent requests, cap is 2", peak.Load())
	}
}

// Finding: HTTP/2 allowed 250 concurrent streams per client connection.
func TestMaxConcurrentStreamsApplied(t *testing.T) {
	up, inFlight, _, release := blockingUpstream(t)
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{MaxConcurrentStreams: 2}
	f := startFixture(t, l)
	tr := &http.Transport{TLSClientConfig: f.clientTLS(), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if resp, err := c.Get("https://" + f.addr("web") + "/"); err == nil {
				_, _ = io.ReadAll(resp.Body) // held until release
				resp.Body.Close()
			}
		}()
	}
	eventually(t, 5*time.Second, func() bool { return inFlight.Load() == 6 }, "six requests in flight")
	// With at most 2 streams per connection, the client needed >= 3 connections.
	if n := f.srv.Metrics().ActiveConnections.Value("web"); n < 3 {
		t.Fatalf("%v client connections for 6 concurrent requests; the stream limit is not applied", n)
	}
	close(release)
	wg.Wait()
}

func bodyIdleListener(upstream string) config.Listener {
	l := httpListener(upstream)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(300 * time.Millisecond)}
	return l
}

// Finding: a stalled request body held a slot and an upstream connection
// forever.
func TestStalledRequestBodyIsCutOff(t *testing.T) {
	up, _ := recordingUpstream(t)
	f := startFixture(t, bodyIdleListener(up.URL))
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n0123456789")
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("stalled body held for %s", elapsed)
	}
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Fatalf("status %d, want 408 or a closed connection", resp.StatusCode)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := f.srv.Metrics().UpstreamErrors.Value("web"); n != 0 {
		t.Fatalf("a stalled client was counted as %v upstream errors", n)
	}
}

func TestSlowButProgressingUploadSucceeds(t *testing.T) {
	var got atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got.Store(n)
		fmt.Fprint(w, "ok")
	}))
	defer up.Close()
	f := startFixture(t, bodyIdleListener(up.URL))
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < 12; i++ { // 1.2s in total, 4x the idle timeout
			_, _ = pw.Write([]byte("0123456789"))
			time.Sleep(100 * time.Millisecond)
		}
		pw.Close()
	}()
	req, _ := http.NewRequest("POST", "https://"+f.addr("web")+"/", pr)
	req.ContentLength = 120
	resp, err := f.httpClient(f.clientTLS(), false).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || got.Load() != 120 {
		t.Fatalf("status %d, upstream got %d bytes", resp.StatusCode, got.Load())
	}
}

// Quiet streaming responses, slow upstream responses after the request body
// ended, and quiet WebSockets must not be affected by body_idle_timeout.
func TestBodyIdleTimeoutDoesNotBreakStreams(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: a\n\n")
			w.(http.Flusher).Flush()
			time.Sleep(800 * time.Millisecond)
			fmt.Fprint(w, "data: b\n\n")
		case "/slow":
			_, _ = io.Copy(io.Discard, r.Body)
			time.Sleep(800 * time.Millisecond)
			fmt.Fprint(w, "slow-ok")
		case "/ws":
			conn, brw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = brw.Flush()
			_, _ = io.Copy(conn, brw)
		}
	}))
	defer up.Close()
	f := startFixture(t, bodyIdleListener(up.URL))

	for _, h2 := range []bool{false, true} {
		c := f.httpClient(f.clientTLS(), h2)
		resp, err := c.Get("https://" + f.addr("web") + "/stream")
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(b) != "data: a\n\ndata: b\n\n" {
			t.Fatalf("h2=%v quiet stream: %q %v", h2, b, err)
		}
		resp, err = c.Post("https://"+f.addr("web")+"/slow", "text/plain", strings.NewReader("small body"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(b) != "slow-ok" {
			t.Fatalf("h2=%v slow response after body: %d %q", h2, resp.StatusCode, b)
		}
	}

	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("ws: %v %v", resp, err)
	}
	time.Sleep(800 * time.Millisecond) // quiet for longer than body_idle_timeout
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("quiet websocket broken: %q %v", buf, err)
	}
}

// Finding: a client that stops reading the response held the connection
// forever.
func TestClientThatStopsReadingIsCutOff(t *testing.T) {
	const total = 512 << 20
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 32<<10)
		for sent := 0; sent < total; sent += len(buf) {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	defer up.Close()
	f := startFixture(t, bodyIdleListener(up.URL))
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	time.Sleep(2 * time.Second) // stop reading
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, _ := io.Copy(io.Discard, conn)
	if n >= total {
		t.Fatalf("received the whole %d byte response; the stalled write was never cut off", n)
	}
}

func TestHSTSOnProxyGeneratedResponses(t *testing.T) {
	dead := deadAddr(t)
	for maxAge, want := range map[time.Duration]string{time.Hour: "max-age=3600", 0: "max-age=0"} {
		l := httpListener("http://" + dead)
		l.HTTP = &config.HTTPOptions{HSTS: config.HSTS{Enabled: true, MaxAge: config.DurationPtr(maxAge)}}
		f := startFixture(t, l)
		resp, err := f.httpClient(f.clientTLS(), false).Get("https://" + f.addr("web") + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Strict-Transport-Security") != want {
			t.Fatalf("status %d HSTS %q, want 502 with %q", resp.StatusCode, resp.Header.Get("Strict-Transport-Security"), want)
		}
		resp, _, err = rawExchange(t, f, "web", "GET /../x HTTP/1.1\r\nHost: x\r\n\r\n")
		if err != nil || resp.Header.Get("Strict-Transport-Security") != want {
			t.Fatalf("400 response without HSTS: %v %v", resp, err)
		}
	}
}

// Finding: the upstream path prefix was not a boundary.
func TestDotSegmentsRejected(t *testing.T) {
	up, seen := recordingUpstream(t)
	f := startFixture(t, httpListener(up.URL+"/app"))
	for _, p := range []string{"/../secret", "/%2e%2e/secret", "/.%2E/secret", "/a/../../secret",
		"/..%2fsecret", "/..%5csecret", "/..;/secret", "/./x", "/%2E", "/x/%2e%2e%2f%2e%2e/secret"} {
		resp, _, err := rawExchange(t, f, "web", "GET "+p+" HTTP/1.1\r\nHost: x\r\n\r\n")
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", p, resp.StatusCode)
		}
	}
	if s := seen(); s.path != "" {
		t.Fatalf("a dot-segment request reached the upstream: %q", s.path)
	}
	for _, p := range []string{"/a.b/c.txt", "/.well-known/acme", "/x..y", "/v1.2/"} {
		resp, _, err := rawExchange(t, f, "web", "GET "+p+" HTTP/1.1\r\nHost: x\r\n\r\n")
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s: %v %v", p, resp, err)
		}
		if s := seen(); s.path != "/app"+p {
			t.Errorf("%s: upstream got %q", p, s.path)
		}
	}
}

func TestPathHasDotSegment(t *testing.T) {
	for p, want := range map[string]bool{
		"/": false, "/a/b": false, "/a.b": false, "/.well-known/x": false, "*": false,
		"/..": true, "/a/.": true, "/%2e": true, "/%2E%2e/": true, "/..%2F": true, "/x/..%5c": true,
		"/..;jsessionid=1/": true, "/.%zz": true,
	} {
		if got := pathHasDotSegment(p); got != want {
			t.Errorf("%q: got %v want %v", p, got, want)
		}
	}
}

// Finding: tcp idle_timeout defaulted to 0, so silent clients held slots and
// upstream connections forever.
func TestTCPIdleTimeoutClosesSilentClient(t *testing.T) {
	ln := echoServer(t, nil)
	l := tcpListener(ln.Addr().String())
	l.TCP = &config.TCPOptions{IdleTimeout: config.DurationPtr(300 * time.Millisecond)}
	f := startFixture(t, l)
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("silent client not closed by idle timeout (err %v after %s)", err, time.Since(start))
	}
	eventually(t, 2*time.Second, func() bool { return f.srv.Metrics().ActiveConnections.Value("raw") == 0 }, "slot released")
}

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t *testing.T) (a, b net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	a, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b = <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// Finding: after one side half-closed, the stream could stay open forever.
func TestPipeHalfCloseLinger(t *testing.T) {
	clientPeer, clientSide := tcpPair(t)
	upSide, upPeer := tcpPair(t)
	done := make(chan struct{})
	go func() {
		pipeWith(clientSide, upSide, 0, 300*time.Millisecond) // idle disabled, linger 300ms
		close(done)
	}()
	// The client sends a request and half-closes.
	_, _ = clientPeer.Write([]byte("req"))
	_ = clientPeer.(*net.TCPConn).CloseWrite()
	buf := make([]byte, 3)
	if _, err := io.ReadFull(upPeer, buf); err != nil {
		t.Fatal(err)
	}
	if n, err := upPeer.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("half-close not propagated: %d %v", n, err)
	}
	// The upstream keeps answering slowly but steadily: the stream stays up.
	for i := 0; i < 5; i++ {
		time.Sleep(150 * time.Millisecond)
		if _, err := upPeer.Write([]byte("x")); err != nil {
			t.Fatalf("stream closed while the remaining direction was active: %v", err)
		}
	}
	got := make([]byte, 5)
	_ = clientPeer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(clientPeer, got); err != nil {
		t.Fatalf("response after half-close lost: %v", err)
	}
	// Then the upstream goes silent without closing: cut off after the linger.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("half-closed silent stream was never closed")
	}
}

func TestPipeWriteStallBounded(t *testing.T) {
	clientPeer, clientSide := tcpPair(t)
	upSide, upPeer := tcpPair(t)
	_ = clientPeer // never reads
	done := make(chan struct{})
	go func() {
		pipeWith(clientSide, upSide, 0, 300*time.Millisecond)
		close(done)
	}()
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := upPeer.Write(buf); err != nil {
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a client that never reads blocked the stream forever")
	}
}

// Finding: the gauge was reset to 0 after the accept loop had started and
// could go negative.
func TestActiveConnectionsGaugeInitialisedBeforeAccept(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// A connection already waiting in the backlog before the listener starts.
	early, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := certs.SelfSigned([]string{"localhost"}, time.Hour)
	m := NewMetrics()
	m.ActiveConnections.Set(7, "g") // stale value from a previous run
	ln := newTLSListener("g", raw, &tls.Config{Certificates: []tls.Certificate{cert}}, 5*time.Second, 10, false, testLogger(t), m)
	defer ln.Close()
	eventually(t, 2*time.Second, func() bool { return m.ActiveConnections.Value("g") == 1 }, "gauge counts the early connection")
	time.Sleep(50 * time.Millisecond)
	if v := m.ActiveConnections.Value("g"); v != 1 {
		t.Fatalf("gauge overwritten to %v", v)
	}
	early.Close()
	eventually(t, 7*time.Second, func() bool { return m.ActiveConnections.Value("g") == 0 }, "gauge back to 0")
}
