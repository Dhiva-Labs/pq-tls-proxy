package proxy

// Regression tests for the fifth review round.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

func earlyRejectUpstream(t *testing.T) *httptest.Server {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadFull(r.Body, make([]byte, 1024))
		w.Header().Set("Connection", "close")
		http.Error(w, "rejected", http.StatusUnauthorized)
	}))
	t.Cleanup(up.Close)
	return up
}

func uploadFraming(chunked bool, size int) (hdr string, frame func([]byte) []byte) {
	if chunked {
		return "POST /u HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
			func(p []byte) []byte { return []byte(fmt.Sprintf("%x\r\n%s\r\n", len(p), p)) }
	}
	return fmt.Sprintf("POST /u HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", size),
		func(p []byte) []byte { return p }
}

// Round 5, finding 1: after an early reply to a client that is still
// uploading, the leftover body must be discarded for up to
// body_idle_timeout, for chunked bodies as for Content-Length ones. Failing
// the in-flight read left net/http's chunked reader in a permanent error
// state, so the connection was closed (reset) under the uploading client
// right after the reply.
func TestEarlyReplyDrainsActiveUpload(t *testing.T) {
	const idle = 2 * time.Second
	l := httpListener(earlyRejectUpstream(t).URL)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(idle)}
	f := startFixture(t, l)
	data := bytes.Repeat([]byte("x"), 1024)
	for _, chunked := range []bool{false, true} {
		conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		hdr, frame := uploadFraming(chunked, 200000)
		_, _ = io.WriteString(conn, hdr)
		_, _ = conn.Write(frame(data))
		go func() { // keeps uploading 1 KiB every 20 ms
			for {
				time.Sleep(20 * time.Millisecond)
				if _, err := conn.Write(frame(data)); err != nil {
					return
				}
			}
		}()
		br := bufio.NewReader(conn)
		start := time.Now()
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		if el := time.Since(start); resp.StatusCode != 401 || el > time.Second {
			t.Fatalf("chunked=%v: status %d after %s, want the 401 promptly", chunked, resp.StatusCode, el)
		}
		replied := time.Now()
		_, _ = br.ReadByte() // until the proxy closes
		el := time.Since(replied)
		if el < idle/2 {
			t.Errorf("chunked=%v: connection closed %s after the early reply while the client was still uploading; want leftover bytes discarded for up to %s",
				chunked, el.Round(time.Millisecond), idle)
		}
		if el > idle+2*time.Second {
			t.Errorf("chunked=%v: connection held %s after the reply, beyond the drain bound", chunked, el)
		}
		conn.Close()
	}
}

// dialSmallSndbuf dials addr with a 4 KiB socket send buffer, so a large
// write blocks until the proxy actually reads, then runs TLS over it.
func dialSmallSndbuf(t *testing.T, addr string, cfg *tls.Config) *tls.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second, Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, 4096)
		}); err != nil {
			return err
		}
		return serr
	}}
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(raw, cfg)
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	return c
}

// A client that writes its whole body (about 200 KiB, under net/http's
// 256 KiB drain cap) before reading the response gets no write error, and
// then reads the early reply, chunked or not. The small send buffer makes
// the leftover exceed what socket buffers can absorb, so this fails if the
// proxy closes instead of draining.
func TestEarlyReplyWholeBodyWriterNoWriteError(t *testing.T) {
	l := httpListener(earlyRejectUpstream(t).URL)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(2 * time.Second)}
	f := startFixture(t, l)
	data := bytes.Repeat([]byte("y"), 1024)
	for _, chunked := range []bool{false, true} {
		conn := dialSmallSndbuf(t, f.addr("web"), f.clientTLS())
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		hdr, frame := uploadFraming(chunked, 200*len(data))
		var buf bytes.Buffer
		buf.WriteString(hdr)
		for i := 0; i < 200; i++ {
			buf.Write(frame(data))
		}
		if chunked {
			buf.WriteString("0\r\n\r\n")
		}
		if _, err := conn.Write(buf.Bytes()); err != nil {
			t.Errorf("chunked=%v: write error %v (the proxy closed instead of draining)", chunked, err)
			conn.Close()
			continue
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("chunked=%v: %v", chunked, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("chunked=%v: status %d", chunked, resp.StatusCode)
		}
		conn.Close()
	}
}

// pacedConn limits the write rate of the underlying connection, modelling a
// slow uplink: with 16 KiB TLS records, each record takes longer than
// finishGrace to arrive.
type pacedConn struct {
	net.Conn
	bytesPerSec int
}

func (c *pacedConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > 4096 {
			n = 4096
		}
		time.Sleep(time.Duration(n) * time.Second / time.Duration(c.bytesPerSec))
		m, err := c.Conn.Write(p[:n])
		written += m
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}

// Round 6, finding 1: a chunked uploader whose next TLS record takes longer
// than finishGrace to arrive (slow uplink, or frames sent a few hundred ms
// apart) had its in-flight read failed after an early Content-Length
// reply; net/http's chunked reader kept the error and the connection was
// closed without draining. A write-then-read client then got a write error
// and never read the 401. The same holds for replies with "Content-Length: 0"
// (what net/http sends for a bare WriteHeader) and for 204.
func TestEarlyReplyDrainsSlowChunkedUpload(t *testing.T) {
	replies := []struct {
		name   string
		status int
		wantCL string // expected Content-Length header on the reply
		reply  func(w http.ResponseWriter)
	}{
		{"content-length body", 401, "9", func(w http.ResponseWriter) { http.Error(w, "rejected", 401) }},
		{"content-length 0", 401, "0", func(w http.ResponseWriter) { w.WriteHeader(401) }},
		{"no content", 204, "", func(w http.ResponseWriter) { w.WriteHeader(204) }},
	}
	for _, rp := range replies {
		t.Run(rp.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.ReadFull(r.Body, make([]byte, 1024))
				w.Header().Set("Connection", "close")
				rp.reply(w)
			}))
			t.Cleanup(up.Close)
			testEarlyReplyDrainsSlowChunkedUpload(t, up.URL, rp.status, rp.wantCL)
		})
	}
}

func testEarlyReplyDrainsSlowChunkedUpload(t *testing.T, upstream string, status int, wantCL string) {
	const idle = 4 * time.Second
	l := httpListener(upstream)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(idle)}
	f := startFixture(t, l)
	checkReply := func(t *testing.T, resp *http.Response) {
		t.Helper()
		if resp.StatusCode != status {
			t.Fatalf("status %d, want %d", resp.StatusCode, status)
		}
		if got := resp.Header.Get("Content-Length"); got != wantCL {
			t.Fatalf("Content-Length %q, want %q", got, wantCL)
		}
	}

	t.Run("slow uplink, write then read", func(t *testing.T) {
		raw, err := net.Dial("tcp", f.addr("web"))
		if err != nil {
			t.Fatal(err)
		}
		cfg := f.clientTLS()
		cfg.DynamicRecordSizingDisabled = true // full 16 KiB records
		conn := tls.Client(&pacedConn{Conn: raw, bytesPerSec: 64 << 10}, cfg)
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		hdr, frame := uploadFraming(true, 0)
		var buf bytes.Buffer
		buf.WriteString(hdr)
		for i := 0; i < 8; i++ { // 128 KiB in 16 KiB chunks: about 2s at 64 KiB/s
			buf.Write(frame(bytes.Repeat([]byte("s"), 16<<10)))
		}
		buf.WriteString("0\r\n\r\n")
		if _, err := conn.Write(buf.Bytes()); err != nil {
			t.Fatalf("write error %v: the proxy closed under a slow chunked uploader instead of draining", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "POST"})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		checkReply(t, resp)
	})

	t.Run("frames 250ms apart", func(t *testing.T) {
		conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		hdr, frame := uploadFraming(true, 0)
		_, _ = io.WriteString(conn, hdr)
		_, _ = conn.Write(frame(bytes.Repeat([]byte("f"), 2048)))
		go func() {
			for {
				time.Sleep(250 * time.Millisecond)
				if _, err := conn.Write(frame(bytes.Repeat([]byte("f"), 1024))); err != nil {
					return
				}
			}
		}()
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: "POST"})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		replied := time.Now()
		checkReply(t, resp)
		_, _ = br.ReadByte() // until the proxy closes
		if el := time.Since(replied); el < idle/2 {
			t.Fatalf("connection closed %s after the early reply while the client was still uploading", el.Round(time.Millisecond))
		}
	})
}

// A stalled chunked client after an early reply is still bounded.
func TestEarlyReplyStalledChunkedClientBounded(t *testing.T) {
	const idle = 2 * time.Second
	l := httpListener(earlyRejectUpstream(t).URL)
	l.HTTP = &config.HTTPOptions{BodyIdleTimeout: config.DurationPtr(idle)}
	f := startFixture(t, l)
	conn, err := tls.Dial("tcp", f.addr("web"), f.clientTLS())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	hdr, frame := uploadFraming(true, 0)
	_, _ = io.WriteString(conn, hdr)
	_, _ = conn.Write(frame(bytes.Repeat([]byte("z"), 2048))) // then stall
	start := time.Now()
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	if el := time.Since(start); resp.StatusCode != 401 || el > time.Second {
		t.Fatalf("status %d after %s", resp.StatusCode, el)
	}
	_ = conn.SetReadDeadline(time.Now().Add(idle + 2*time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("unexpected data")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("stalled chunked client's connection not closed within the drain bound")
	}
}
