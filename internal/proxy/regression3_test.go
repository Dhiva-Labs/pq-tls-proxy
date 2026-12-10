package proxy

// Regression tests for the third review round.

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

// Round 3, finding 1: early replies were held back until the drain bound
// ended (up to body_idle_timeout), and a stalled body's 408 came after
// 2 x idle. A 3s idle makes the delay visible.
func TestEarlyReplyNotDelayedByDrain(t *testing.T) {
	const idle = 3 * time.Second
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stall" {
			_, _ = io.ReadAll(r.Body) // waits for the whole body
			return
		}
		w.Header().Set("Connection", "close") // reply without draining the body
		http.Error(w, "denied", http.StatusUnauthorized)
	}))
	defer up.Close()
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(idle)}
	f := startFixture(t, l)

	exchange := func(raw string, wantStatus int, within time.Duration) {
		t.Helper()
		conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		start := time.Now()
		_, _ = io.WriteString(conn, raw) // then pause / stall
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		el := time.Since(start) // the response has arrived
		resp.Body.Close()
		if resp.StatusCode != wantStatus || el > within {
			t.Fatalf("got %d after %s, want %d within %s", resp.StatusCode, el, wantStatus, within)
		}
		if !resp.Close {
			t.Fatal("response with unread body bytes must close the connection")
		}
		if wantStatus == http.StatusRequestTimeout {
			// After a stall the connection is closed at once, not after
			// another drain period.
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := br.ReadByte(); err == nil {
				t.Fatal("unexpected data after the 408")
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("connection not closed promptly after the 408")
			}
		}
	}
	// (a) Expect: 100-continue, body never sent.
	exchange("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\nExpect: 100-continue\r\n\r\n", http.StatusUnauthorized, time.Second)
	// (b) 10 of 1000 body bytes, then a pause.
	exchange("POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n0123456789", http.StatusUnauthorized, time.Second)
	// (c) A stalled body gets its 408 after about 1 x idle.
	exchange("POST /stall HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n0123456789", http.StatusRequestTimeout, idle*3/2)
}

// Round 3, finding 2: read_timeout / write_timeout were not enforced while
// body_idle_timeout (default on) was active.
func TestHardCapsEnforcedWithBodyIdle(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/read":
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprintf(w, "read %d", n)
		case "/write":
			for i := 0; i < 20; i++ {
				_, _ = w.Write([]byte("x"))
				w.(http.Flusher).Flush()
				time.Sleep(200 * time.Millisecond)
			}
		}
	}))
	defer up.Close()
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{ReadTimeout: config.Duration(time.Second), WriteTimeout: config.Duration(time.Second)}
	f := startFixture(t, l) // default body_idle_timeout (60s)

	for _, h2 := range []bool{false, true} {
		c := f.httpClient(f.clientTLS(), h2)
		// read_timeout: a 20-byte body trickled over 4s must not be accepted.
		pr, pw := io.Pipe()
		go func() {
			for i := 0; i < 20; i++ {
				if _, err := pw.Write([]byte("x")); err != nil {
					return
				}
				time.Sleep(200 * time.Millisecond)
			}
			pw.Close()
		}()
		req, _ := http.NewRequest("POST", "https://"+f.addr("web")+"/read", pr)
		req.ContentLength = 20
		start := time.Now()
		resp, err := c.Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) == "read 20" {
				t.Fatalf("h2=%v: read_timeout 1s not enforced: body accepted after %s", h2, time.Since(start))
			}
		}
		if el := time.Since(start); el > 2500*time.Millisecond {
			t.Fatalf("h2=%v: read_timeout took %s", h2, el)
		}
		pw.CloseWithError(io.ErrClosedPipe)

		// write_timeout: a response streamed over 4s must be cut at ~1s.
		start = time.Now()
		resp, err = c.Get("https://" + f.addr("web") + "/write")
		if err == nil {
			b, rerr := io.ReadAll(resp.Body)
			resp.Body.Close()
			if rerr == nil && len(b) == 20 {
				t.Fatalf("h2=%v: write_timeout 1s not enforced: full response after %s", h2, time.Since(start))
			}
		}
		if el := time.Since(start); el > 2500*time.Millisecond {
			t.Fatalf("h2=%v: write_timeout took %s", h2, el)
		}
	}
}

// Round 3, finding 3: a WebSocket whose client stops reading was never cut
// off. A quiet but healthy WebSocket (the peer reads, nothing is pending)
// must stay up.
func TestWebSocketSlowReaderCutOffQuietKept(t *testing.T) {
	var floodErr atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = brw.Flush()
		switch r.URL.Path {
		case "/flood":
			buf := make([]byte, 64<<10)
			for {
				if _, err := conn.Write(buf); err != nil {
					floodErr.Store(err)
					return
				}
			}
		case "/ticks": // a message every 600ms (longer than the idle bound)
			for i := 0; i < 4; i++ {
				time.Sleep(600 * time.Millisecond)
				if _, err := fmt.Fprintf(conn, "tick%d;", i); err != nil {
					return
				}
			}
		}
	}))
	defer up.Close()
	l := httpListener(up.URL)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(300 * time.Millisecond),
		MaxUpstreamConnections: config.IntPtr(1), UpstreamResponseHeaderTimeout: config.DurationPtr(time.Second)}
	f := startFixture(t, l)

	upgrade := func(path string) (net.Conn, *bufio.Reader) {
		conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != 101 {
			t.Fatalf("%s: %v %v", path, resp, err)
		}
		return conn, br
	}

	// Quiet but healthy: everything arrives although each gap exceeds the bound.
	conn, br := upgrade("/ticks")
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, _ := io.ReadAll(br)
	conn.Close()
	if string(got) != "tick0;tick1;tick2;tick3;" {
		t.Fatalf("quiet websocket lost data: %q", got)
	}

	// Slow reader: the client never reads while the upstream floods.
	conn, _ = upgrade("/flood")
	defer conn.Close()
	eventually(t, 10*time.Second, func() bool { return floodErr.Load() != nil }, "upstream write fails once the client stops reading")
	// The single upstream slot is free again.
	eventually(t, 5*time.Second, func() bool {
		resp, err := f.httpClient(f.clientTLS(), false).Get("https://" + f.addr("web") + "/ticks-plain")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode != http.StatusServiceUnavailable
	}, "upstream slot released")
}

// Round 3, finding 4: HSTS was dropped from the final response after a
// relayed 1xx.
func TestHSTSSurvives1xx(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		fmt.Fprint(w, "page")
	}))
	defer up.Close()
	// An upstream that sends 103 and then disconnects.
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	go func() {
		for {
			c, err := raw.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = http.ReadRequest(bufio.NewReader(c))
				_, _ = io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n")
			}()
		}
	}()
	for _, idle := range []time.Duration{0, time.Minute} {
		for target, wantStatus := range map[string]int{up.URL: 200, "http://" + raw.Addr().String(): 502} {
			l := httpListener(target)
			l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(idle),
				HSTS: config.HSTS{Enabled: true, MaxAge: config.DurationPtr(time.Hour)}}
			f := startFixture(t, l)
			for _, h2 := range []bool{false, true} {
				resp, err := f.httpClient(f.clientTLS(), h2).Get("https://" + f.addr("web") + "/")
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != wantStatus || resp.Header.Get("Strict-Transport-Security") != "max-age=3600" {
					t.Fatalf("idle=%s h2=%v target=%s: status %d STS %q", idle, h2, target, resp.StatusCode,
						resp.Header.Get("Strict-Transport-Security"))
				}
			}
		}
	}
}

// uploadCapture is an upstream that records how the client->upstream stream
// ended.
func uploadCapture(t *testing.T) (net.Listener, chan error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	res := make(chan error, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				_, err := io.ReadAll(c)
				res <- err
			}()
		}
	}()
	return ln, res
}

// Round 3, finding 5: a client TLS stream cut without close_notify reached
// the upstream as a clean FIN.
func TestTCPClientEOFWithoutCloseNotifyIsAbort(t *testing.T) {
	ln, res := uploadCapture(t)
	f := startFixture(t, tcpListener(ln.Addr().String()))

	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("PARTIAL-UPLOAD"))
	time.Sleep(100 * time.Millisecond)
	_ = conn.NetConn().(*net.TCPConn).CloseWrite() // FIN, no close_notify
	if err := <-res; !isReset(err) {
		t.Fatalf("truncated upload reached the upstream as %v, want a reset", err)
	}
	conn.Close()

	// Control: a real close_notify is still a clean end.
	conn, err = tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("COMPLETE-UPLOAD"))
	_ = conn.CloseWrite()
	if err := <-res; err != nil {
		t.Fatalf("clean close_notify reached the upstream as %v", err)
	}
}

// Round 3, finding 6: an upstream dial failure ended the client stream with
// an authenticated close_notify.
func TestTCPDialFailureAbortsClient(t *testing.T) {
	f := startFixture(t, tcpListener(deadAddr(t)))
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The reset may arrive before the write: then the write reports it and
	// consumes the socket error, and the following read sees a plain EOF.
	// A clean close_notify gives neither.
	_, werr := conn.Write([]byte("request"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(conn)
	if !isReset(werr) && !isReset(err) {
		t.Fatalf("upstream down seen as %q, write %v, read %v; want a reset", got, werr, err)
	}
}

// Round 3, finding 7: streams cut at the shutdown deadline reached the
// upstream as a clean FIN.
func TestTCPShutdownDeadlineCutIsAbort(t *testing.T) {
	ln, res := uploadCapture(t)
	f := startFixture(t, tcpListener(ln.Addr().String()))
	conn, err := tls.Dial("tcp", f.addr("raw"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("upload-part-1"))
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f.srv.Shutdown(ctx)
	if err := <-res; !isReset(err) {
		t.Fatalf("upstream saw the cut as %v, want a reset", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadAll(conn); err == nil || !strings.Contains(err.Error(), "reset") {
		t.Fatalf("client saw the cut as %v, want a reset", err)
	}
}
