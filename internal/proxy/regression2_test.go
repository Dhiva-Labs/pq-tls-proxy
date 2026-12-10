package proxy

// Regression tests for the second review round.

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

// patternReader produces n bytes without allocating them.
type patternReader struct{ n int }

func (r *patternReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, io.EOF
	}
	if len(p) > r.n {
		p = p[:r.n]
	}
	for i := range p {
		p[i] = 'a'
	}
	r.n -= len(p)
	return len(p), nil
}

// earlyReplyUpstream reads 1 KiB of the request body and answers 413
// without draining the rest.
func earlyReplyUpstream(t *testing.T) *httptest.Server {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 1024)
		_, _ = io.ReadFull(r.Body, buf)
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}))
	t.Cleanup(up.Close)
	return up
}

// Round 2, finding 1: idleBody called ResponseController.SetReadDeadline from
// the transport's goroutine after the HTTP/2 handler had returned, crashing
// the whole process with a nil dereference in net/http. The reviewer's
// reproduction crashed within 0.1-1.3s; this runs sustained concurrent load
// (default body_idle_timeout) for several seconds. PQPROXY_CRASH_SECONDS
// extends it.
func TestH2EarlyUpstreamReplyUnderLoadDoesNotCrash(t *testing.T) {
	up := earlyReplyUpstream(t)
	f := startFixture(t, httpListener(up.URL)) // default body_idle_timeout (60s)
	addr := f.addr("web")
	dur := 6 * time.Second
	if v := os.Getenv("PQPROXY_CRASH_SECONDS"); v != "" {
		if d, err := time.ParseDuration(v + "s"); err == nil {
			dur = d
		}
	}
	for _, h2 := range []bool{true, false} {
		tr := &http.Transport{TLSClientConfig: f.clientTLS(), ForceAttemptHTTP2: h2}
		c := &http.Client{Transport: tr, Timeout: 20 * time.Second}
		deadline := time.Now().Add(dur / 2)
		var wg sync.WaitGroup
		var ok, other atomic.Int64
		for g := 0; g < 16; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(deadline) {
					req, _ := http.NewRequest("POST", "https://"+addr+"/upload", &patternReader{n: 8 << 20})
					resp, err := c.Do(req)
					if err != nil {
						continue // the client may see the early close mid-upload
					}
					wantProto := 1
					if h2 {
						wantProto = 2
					}
					if resp.ProtoMajor != wantProto {
						t.Errorf("proto %d", resp.ProtoMajor)
					}
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					if resp.StatusCode == http.StatusRequestEntityTooLarge {
						ok.Add(1)
					} else {
						other.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		tr.CloseIdleConnections()
		if ok.Load() == 0 {
			t.Fatalf("h2=%v: no 413 responses received (other: %d)", h2, other.Load())
		}
		t.Logf("h2=%v: %d early replies relayed, %d other", h2, ok.Load(), other.Load())
	}
	// The proxy is still alive and serving.
	resp, err := f.httpClient(f.clientTLS(), true).Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

// Round 2, finding 2: after a 408 for a stalled body the HTTP/1 connection
// was kept alive and the rest of the body was parsed as a second request.
func TestStalledBody408ClosesConnection(t *testing.T) {
	var smuggled atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/smuggled" {
			smuggled.Store(true)
		}
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer up.Close()
	f := startFixture(t, bodyIdleListener(up.URL))
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "POST /outer HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabcd")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout || !resp.Close {
		t.Fatalf("status %d Close=%v, want 408 with Connection: close", resp.StatusCode, resp.Close)
	}
	// The remaining 96 body bytes, shaped as a request.
	inner := "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
	_, _ = io.WriteString(conn, inner+strings.Repeat("x", 96-len(inner)))
	if resp2, err := http.ReadResponse(br, nil); err == nil {
		resp2.Body.Close()
		t.Fatalf("a second response (%d) was sent for the leftover body bytes", resp2.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if smuggled.Load() {
		t.Fatal("leftover body bytes reached the upstream as a request")
	}
}

// A fully sent body keeps the connection reusable (no needless closes).
func TestKeepAliveWithCompleteBody(t *testing.T) {
	up, _ := recordingUpstream(t)
	f := startFixture(t, bodyIdleListener(up.URL))
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	for i := 0; i < 3; i++ {
		_, _ = io.WriteString(conn, "POST /p HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.Close {
			t.Fatalf("request %d: status %d Close=%v", i, resp.StatusCode, resp.Close)
		}
	}
}

// Round 2, finding 3: a stalled body with an early upstream reply (or an
// unreachable upstream, or a proxy-generated error) held the handler, its
// upstream slot and the connection forever.
func TestStalledBodyEarlyReplyFreesUpstreamSlot(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			// Reply without reading the body. "Connection: close" stops the
			// upstream's own net/http from draining the body first.
			w.Header().Set("Connection", "close")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, "second")
	}))
	defer up.Close()
	l := bodyIdleListener(up.URL)
	l.HTTP.MaxUpstreamConnections = config.IntPtr(1)
	l.HTTP.UpstreamResponseHeaderTimeout = config.DurationPtr(5 * time.Second)
	f := startFixture(t, l)

	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabcd") // then stall
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !resp.Close {
		t.Fatalf("status %d Close=%v, want the 401 with Connection: close", resp.StatusCode, resp.Close)
	}
	// The single upstream slot must be released promptly.
	start := time.Now()
	r2, err := f.httpClient(f.clientTLS(), false).Get("https://" + f.addr("web") + "/b")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 || string(b) != "second" || time.Since(start) > 3*time.Second {
		t.Fatalf("second request: %d %q after %s (slot not released)", r2.StatusCode, b, time.Since(start))
	}
	// The stalled connection is closed after the drain bound.
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("stalled connection still open")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("stalled connection not closed within the drain bound")
	}
}

func TestStalledBodyProxyErrorsDeliveredPromptly(t *testing.T) {
	dead := deadAddr(t)
	f := startFixture(t, bodyIdleListener("http://"+dead))
	for path, want := range map[string]int{"/x": http.StatusBadGateway, "/a/../b": http.StatusBadRequest} {
		conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, "POST "+path+" HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabcd")
		start := time.Now()
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != want || !resp.Close || time.Since(start) > 3*time.Second {
			t.Fatalf("%s: status %d Close=%v after %s", path, resp.StatusCode, resp.Close, time.Since(start))
		}
		conn.Close()
	}
}

// Round 2, finding 4: a cancelled request context produced an empty 200 OK.
func TestCancelledContextIsNot200(t *testing.T) {
	up, _, _, release := blockingUpstream(t)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, "real content")
	}))
	defer slow.Close()
	_ = release

	halfClose := func(f *fixture, raw string) (*http.Response, error) {
		conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, raw)
		_ = conn.CloseWrite() // close_notify: the client is done sending but still reads
		return http.ReadResponse(bufio.NewReader(conn), nil)
	}

	f := startFixture(t, httpListener(slow.URL))
	resp, err := halfClose(f, "GET /x HTTP/1.1\r\nHost: x\r\n\r\n")
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 && string(b) != "real content" {
			t.Fatalf("half-closed client got a fabricated 200 with body %q", b)
		}
	}

	// Queued behind max_upstream_connections.
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{MaxUpstreamConnections: config.IntPtr(1)}
	f2 := startFixture(t, l)
	go func() {
		if r, err := f2.httpClient(f2.clientTLS(), false).Get("https://" + f2.addr("web") + "/hold"); err == nil {
			_, _ = io.ReadAll(r.Body)
			r.Body.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond)
	resp, err = halfClose(f2, "GET /queued HTTP/1.1\r\nHost: x\r\n\r\n")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("queued half-closed client got a fabricated 200")
		}
	}
}

// Round 2, finding 5: with idle_timeout <= 60s the linger was not re-armed
// at the half-close, so the remaining direction could be cut immediately.
func TestPipeHalfCloseLingerWithShortIdle(t *testing.T) {
	clientPeer, clientSide := tcpPair(t)
	upSide, upPeer := tcpPair(t)
	go pipe(clientSide, upSide, time.Second) // idle == linger == 1s
	go func() {
		_, _ = io.Copy(io.Discard, upPeer) // reads to EOF
		time.Sleep(300 * time.Millisecond)
		_, _ = upPeer.Write([]byte("upload-ok"))
		_ = upPeer.(*net.TCPConn).CloseWrite()
	}()
	end := time.Now().Add(1900 * time.Millisecond)
	for time.Now().Before(end) {
		if _, err := clientPeer.Write([]byte("chunk")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = clientPeer.(*net.TCPConn).CloseWrite()
	_ = clientPeer.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(clientPeer)
	if err != nil || string(got) != "upload-ok" {
		t.Fatalf("reply after half-close lost: %q %v", got, err)
	}
}

func isReset(err error) bool {
	return err != nil && (errors.Is(err, os.ErrDeadlineExceeded) == false) &&
		(strings.Contains(err.Error(), "reset") || strings.Contains(err.Error(), "broken pipe"))
}

// Round 2, finding 6: an aborted stream ended with a clean TLS close_notify
// / FIN, so truncation looked like a clean end of data.
func TestTCPAbortIsNotACleanEOF(t *testing.T) {
	// The upstream sends a partial response, then resets.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("partial-response"))
			time.Sleep(100 * time.Millisecond)
			_ = c.(*net.TCPConn).SetLinger(0)
			c.Close()
		}
	}()
	f := startFixture(t, tcpListener(ln.Addr().String()))
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if err == nil {
		t.Fatalf("upstream reset reached the client as a clean end of stream (%q)", got)
	}
	if string(got) != "partial-response" {
		t.Logf("received %q before the error", got)
	}

	// Linger cut-off after a client half-close: also not a clean EOF.
	clientPeer, clientSide := tcpPair(t)
	upSide, upPeer := tcpPair(t)
	go pipeWith(clientSide, upSide, 0, 200*time.Millisecond)
	_, _ = clientPeer.Write([]byte("request"))
	_ = clientPeer.(*net.TCPConn).CloseWrite()
	go func() { _, _ = io.Copy(io.Discard, upPeer) }() // upstream never answers
	_ = clientPeer.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err = io.ReadAll(clientPeer)
	if !isReset(err) {
		t.Fatalf("linger cut-off seen as %q, %v; want a connection reset", got, err)
	}
}
