package proxy

// Regression tests for the fourth review round.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

// Round 4, finding 1: an early upstream reply without Content-Length
// (chunked or close-delimited to the client) completed only after the drain
// bound, because the final chunk is written after the handler returns.
func TestEarlyReplyWithoutContentLength(t *testing.T) {
	const idle = 3 * time.Second
	var smuggled atomic.Bool
	chunked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "smuggled") {
			smuggled.Store(true)
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"denied"}`)
		w.(http.Flusher).Flush() // no Content-Length: chunked to the client
	}))
	defer chunked.Close()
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
				// Close-delimited response, then FIN (CloseWrite: a plain
				// Close with unread request bytes would send a reset).
				_, _ = io.WriteString(c, "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\ndenied")
				_ = c.(*net.TCPConn).CloseWrite()
				time.Sleep(500 * time.Millisecond)
			}()
		}
	}()

	for name, target := range map[string]string{"chunked": chunked.URL, "close-delimited": "http://" + raw.Addr().String()} {
		l := httpListener(target)
		l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(idle)}
		f := startFixture(t, l)

		for cname, req := range map[string]string{
			"expect-no-body": "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\nExpect: 100-continue\r\n\r\n",
			"partial-body":   "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n0123456789",
		} {
			conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			start := time.Now()
			_, _ = io.WriteString(conn, req)
			br := bufio.NewReader(conn)
			resp, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatalf("%s/%s: %v", name, cname, err)
			}
			body, err := io.ReadAll(resp.Body) // complete response, incl. the final chunk
			el := time.Since(start)
			if err != nil || resp.StatusCode != 401 || len(body) == 0 || el > time.Second {
				t.Fatalf("%s/%s: status %d body %q err %v after %s (want the whole 401 within 1s)",
					name, cname, resp.StatusCode, body, err, el)
			}
			if name == "chunked" && !resp.Close {
				t.Fatalf("%s/%s: no Connection: close with unread body bytes", name, cname)
			}
			// A stalled client: the connection is closed within the drain bound.
			_ = conn.SetReadDeadline(time.Now().Add(idle + 2*time.Second))
			if _, err := br.ReadByte(); err == nil {
				t.Fatalf("%s/%s: unexpected data after the response", name, cname)
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatalf("%s/%s: stalled connection not closed within the drain bound", name, cname)
			}
			conn.Close()
		}
	}

	// Leftover body bytes shaped as a request never reach the upstream.
	l := httpListener(chunked.URL)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(idle)}
	f := startFixture(t, l)
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	inner := "GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
	_, _ = io.WriteString(conn, fmt.Sprintf("POST /outer HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\nabcd", 4+len(inner)))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_, _ = io.WriteString(conn, inner)
	if r2, err := http.ReadResponse(br, nil); err == nil {
		r2.Body.Close()
		t.Fatalf("a second response (%d) for leftover body bytes", r2.StatusCode)
	}
	time.Sleep(200 * time.Millisecond)
	if smuggled.Load() {
		t.Fatal("leftover body bytes reached the upstream as a request")
	}

	// A Go http.Client that sends Expect: 100-continue.
	tr := &http.Transport{TLSClientConfig: f.clientTLS(), ExpectContinueTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest("POST", "https://"+f.addr("web")+"/go", bytes.NewReader(make([]byte, 1000)))
	req.Header.Set("Expect", "100-continue")
	start := time.Now()
	gresp, err := (&http.Client{Transport: tr, Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(gresp.Body)
	gresp.Body.Close()
	if err != nil || gresp.StatusCode != 401 || len(b) == 0 || time.Since(start) > time.Second {
		t.Fatalf("Go client: %d %q %v after %s", gresp.StatusCode, b, err, time.Since(start))
	}
}

// Round 4, finding 2: finishHTTP1 flushed a hijacked response writer, so an
// upgrade request with an unfinished body panicked inside net/http.
func TestUpgradeWithUnfinishedBodyNoPanic(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(io.Discard, brw)
	}))
	defer up.Close()
	for _, hsts := range []bool{false, true} {
		for name, req := range map[string]string{
			"content-length": "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 100\r\n\r\n0123456789",
			"chunked":        "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
		} {
			logs := &syncBuffer{}
			l := httpListener(up.URL)
			l.HTTP = &config.HTTPOptions{HSTS: config.HSTS{Enabled: hsts}}
			f := startFixtureCfgLogger(t, &config.Config{Listeners: []config.Listener{l}},
				slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
			conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = io.WriteString(conn, req)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil || resp.StatusCode != 101 {
				t.Fatalf("hsts=%v %s: %v %v", hsts, name, resp, err)
			}
			conn.Close()
			time.Sleep(time.Second)
			if out := logs.String(); strings.Contains(out, "panic serving") || strings.Contains(out, "hijacked connection") {
				t.Fatalf("hsts=%v %s: writer used after hijack:\n%s", hsts, name, out)
			}
		}
	}
}

// eofSpy records whether the raw TCP connection returned EOF, to tell a TLS
// close_notify (no raw EOF seen by crypto/tls) from a bare FIN.
type eofSpy struct {
	net.Conn
	sawEOF atomic.Bool
}

func (s *eofSpy) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if err == io.EOF {
		s.sawEOF.Store(true)
	}
	return n, err
}

// Round 4, finding 3: connections that completed the TLS handshake as
// shutdown began were closed with close_notify: an authenticated empty
// stream for a request that never reached the upstream.
func TestShutdownRefusedStreamsAreNotCleanEmpty(t *testing.T) {
	ln := echoServer(t, nil)
	f := startFixture(t, tcpListener(ln.Addr().String()))
	addr := f.addr("raw")
	var cleanEmpty, attempts atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rawConn, err := net.DialTimeout("tcp", addr, time.Second)
				if err != nil {
					return // listener gone
				}
				spy := &eofSpy{Conn: rawConn}
				c := tls.Client(spy, f.clientTLS())
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if err := c.Handshake(); err != nil {
					c.Close()
					continue
				}
				if _, err := c.Write([]byte("ping")); err != nil {
					c.Close()
					continue
				}
				attempts.Add(1)
				buf := make([]byte, 4)
				n, err := io.ReadFull(c, buf)
				if n == 0 && err == io.EOF && !spy.sawEOF.Load() {
					cleanEmpty.Add(1) // close_notify with nothing: the forbidden case
				}
				c.Close()
			}
		}()
	}
	eventually(t, 10*time.Second, func() bool { return attempts.Load() > 0 }, "a client to complete a request")
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	f.srv.Shutdown(ctx)
	close(stop)
	wg.Wait()
	if attempts.Load() == 0 {
		t.Fatal("no client completed a request")
	}
	if n := cleanEmpty.Load(); n != 0 {
		t.Fatalf("%d clients got an authenticated empty stream (close_notify, no data) during shutdown", n)
	}
}

// Found while fixing round 4: when the upstream reply is cut (reset) while
// the client's body is unfinished, ReverseProxy aborts and net/http's
// recovery drained the body under the drain bound before closing, so the
// client learned of the truncation only after body_idle_timeout.
func TestTruncatedUpstreamReplyEndsPromptly(t *testing.T) {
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
				_, _ = http.ReadRequest(bufio.NewReader(c))
				_, _ = io.WriteString(c, "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\ndenied")
				time.Sleep(50 * time.Millisecond)
				_ = c.(*net.TCPConn).SetLinger(0)
				c.Close() // reset: the reply is truncated
			}()
		}
	}()
	l := httpListener("http://" + raw.Addr().String())
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(3 * time.Second)}
	f := startFixture(t, l)
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	start := time.Now()
	_, _ = io.WriteString(conn, "POST /b HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n0123456789")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		_, err = io.ReadAll(resp.Body)
	}
	if err == nil {
		t.Fatal("a truncated upstream reply reached the client as complete")
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("truncation reported after %s, want within 1s", el)
	}
}
