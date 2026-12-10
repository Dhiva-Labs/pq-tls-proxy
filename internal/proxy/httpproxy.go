package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/logsafe"
)

// strippedRequestHeaders are client-supplied headers that upstreams commonly
// trust for the client address, scheme or URL. They are removed from every
// request before pqproxy sets its own X-Forwarded-For/-Proto/-Host. In
// addition, every header starting with "X-Forwarded-" is removed, and
// httputil.ReverseProxy itself removes "Forwarded".
var strippedRequestHeaders = []string{
	"X-Real-Ip",
	"X-Client-Ip",
	"True-Client-Ip",
	"X-Cluster-Client-Ip",
	"X-Original-Forwarded-For",
	"X-Original-Url",
	"X-Rewrite-Url",
	"Front-End-Https",
	"Http2-Settings", // only meaningful for an h2c upgrade, which is never allowed
}

// newUpstreamTransport returns the HTTP transport used to reach the upstream.
func newUpstreamTransport(upstreamTLS *tls.Config, opts *config.HTTPOptions) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	dial := dialer.DialContext
	if idle := opts.BodyIdleTimeout.Get(); idle > 0 {
		// Every write to the upstream (request bodies, WebSocket frames)
		// must make progress within body_idle_timeout too.
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &writeBoundConn{Conn: c, idle: idle}, nil
		}
	}
	maxConns := *opts.MaxUpstreamConnections // 0 = unlimited
	idle := 256
	if maxConns > 0 && maxConns < idle {
		idle = maxConns
	}
	return &http.Transport{
		// Never use HTTP_PROXY/HTTPS_PROXY from the environment: the
		// upstream is a fixed, configured address.
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        upstreamTLS,
		TLSHandshakeTimeout:    10 * time.Second,
		MaxConnsPerHost:        maxConns,
		MaxIdleConns:           idle,
		MaxIdleConnsPerHost:    idle,
		IdleConnTimeout:        90 * time.Second,
		ExpectContinueTimeout:  1 * time.Second,
		ResponseHeaderTimeout:  opts.UpstreamResponseHeaderTimeout.Get(),
		MaxResponseHeaderBytes: 1 << 20,
		// Pass Accept-Encoding and compressed bodies through untouched
		// instead of letting the transport negotiate and decompress.
		DisableCompression: true,
		// HTTP/1.1 to the upstream: legacy apps rarely speak HTTP/2, and
		// HTTP/1.1 is required for WebSocket upgrades.
		ForceAttemptHTTP2: false,
	}
}

// writeBoundConn bounds every write by idle; the deadline is armed only while
// a write is pending.
type writeBoundConn struct {
	net.Conn
	idle time.Duration
}

func (c *writeBoundConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	n, err := c.Conn.Write(p)
	if err == nil {
		_ = c.Conn.SetWriteDeadline(time.Time{})
	}
	return n, err
}

// httpHandler is the http-mode request handler: request checks, upstream
// admission control and per-read/write inactivity deadlines around an
// httputil.ReverseProxy.
type httpHandler struct {
	name      string
	rp        *httputil.ReverseProxy
	hsts      string
	bodyIdle  time.Duration
	readCap   time.Duration // http.read_timeout (0 = none)
	writeCap  time.Duration // http.write_timeout (0 = none)
	sem       chan struct{} // upstream request slots; nil = unlimited
	queueWait time.Duration // max wait for a slot; 0 = until the client gives up
	logger    *slog.Logger
	m         *Metrics
}

// newHTTPHandler returns the reverse proxy handler for an http-mode listener.
func newHTTPHandler(l *config.Listener, target *url.URL, transport http.RoundTripper,
	logger *slog.Logger, m *Metrics) http.Handler {
	opts := l.HTTP
	h := &httpHandler{
		name:      l.Name,
		bodyIdle:  opts.BodyIdleTimeout.Get(),
		readCap:   opts.ReadTimeout.D(),
		writeCap:  opts.WriteTimeout.D(),
		queueWait: opts.UpstreamResponseHeaderTimeout.Get(),
		logger:    logger,
		m:         m,
	}
	if opts.HSTS.Enabled {
		h.hsts = "max-age=" + strconv.FormatInt(int64(opts.HSTS.MaxAge.Get()/time.Second), 10)
		if opts.HSTS.IncludeSubdomains {
			h.hsts += "; includeSubDomains"
		}
	}
	if n := *opts.MaxUpstreamConnections; n > 0 {
		h.sem = make(chan struct{}, n)
	}
	allowed := map[string]bool{}
	for _, u := range opts.AllowedUpgrades {
		allowed[strings.ToLower(u)] = true
	}
	upgradeAllowed := func(v string) bool { return allowed[strings.ToLower(strings.TrimSpace(v))] }

	h.rp = &httputil.ReverseProxy{
		// With Rewrite, ReverseProxy removes hop-by-hop headers and
		// "Forwarded", "X-Forwarded-For", "X-Forwarded-Host" and
		// "X-Forwarded-Proto" before calling it. pqproxy removes the rest of
		// the client-identity headers itself.
		Rewrite: func(pr *httputil.ProxyRequest) {
			for k := range pr.Out.Header {
				if strings.HasPrefix(k, "X-Forwarded-") {
					delete(pr.Out.Header, k)
				}
			}
			for _, k := range strippedRequestHeaders {
				pr.Out.Header.Del(k)
			}
			// Only allow-listed protocols may switch. ReverseProxy has
			// already re-added Connection/Upgrade to pr.Out for an upgrade
			// request; removing them sends it upstream as a plain request.
			// This blocks h2c, which would give the client an unparsed
			// tunnel to the upstream.
			if up := pr.Out.Header.Get("Upgrade"); up != "" && !upgradeAllowed(up) {
				pr.Out.Header.Del("Upgrade")
				pr.Out.Header.Del("Connection")
			}
			pr.SetURL(target)
			pr.SetXForwarded()
			if opts.PreserveHost {
				pr.Out.Host = pr.In.Host
			}
		},
		Transport: transport,
		ErrorLog:  slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
		ModifyResponse: func(res *http.Response) error {
			if res.StatusCode == http.StatusSwitchingProtocols && !upgradeAllowed(res.Header.Get("Upgrade")) {
				return fmt.Errorf("upstream switched to a protocol that is not allowed: %q",
					logsafe.String(res.Header.Get("Upgrade"), 32))
			}
			if h.hsts != "" {
				// Set on the client response by ServeHTTP; drop the
				// upstream's copy so the header is not duplicated.
				res.Header.Del("Strict-Transport-Security")
			}
			return nil
		},
		ErrorHandler: h.proxyError,
	}
	return h
}

func (h *httpHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.hsts != "" {
		// Set before anything else so it is also present on responses the
		// proxy generates itself (400, 408, 502, 503, 504) and on relayed
		// 1xx responses. hstsWriter, the innermost wrapper, re-asserts it on
		// the final status, because ReverseProxy clears the header map
		// after relaying each 1xx (103 Early Hints, 100 Continue).
		w.Header().Set("Strict-Transport-Security", h.hsts)
		w = &hstsWriter{ResponseWriter: w, v: h.hsts}
	}
	var ib *idleBody
	if h.bodyIdle > 0 {
		// Every ResponseController call goes through g, which is disabled
		// before ServeHTTP returns: the request body can still be read by
		// the upstream transport's goroutine after the handler is done, and
		// net/http's HTTP/2 response writer must not be touched then.
		g := &rcGuard{rc: http.NewResponseController(w), http1: r.ProtoMajor == 1}
		// The per-operation deadlines replace net/http's own; keep the
		// read_timeout / write_timeout hard caps by never going past them.
		now := time.Now()
		if h.readCap > 0 {
			g.readLimit = now.Add(h.readCap)
		}
		if h.writeCap > 0 {
			g.writeLimit = now.Add(h.writeCap)
		}
		defer g.finish()
		iw := &idleWriter{ResponseWriter: w, g: g, idle: h.bodyIdle}
		if r.ProtoMajor == 1 {
			// Bound net/http's final flush of the buffered response.
			defer iw.armFinalFlush()
		}
		w = iw
		if r.Body != nil && r.Body != http.NoBody {
			// Wrap the body on a shallow copy only. net/http keeps its own
			// *http.Request and body type, so its close-after-reply logic
			// for unread bodies keeps working.
			r = r.WithContext(r.Context())
			ib = &idleBody{body: r.Body, g: g, idle: h.bodyIdle, http1: r.ProtoMajor == 1}
			r.Body = ib
			if ib.http1 {
				// Runs after the upstream slot is released and before the
				// guard is finished.
				defer ib.finishHTTP1(iw)
			}
		} else {
			g.setEOF() // nothing to read or drain
		}
	}
	if pathHasDotSegment(r.URL.EscapedPath()) {
		h.logger.Debug("rejected request path with dot-segments", "listener", h.name,
			"remote", r.RemoteAddr, "path", logsafe.String(r.URL.EscapedPath(), 256))
		http.Error(w, "bad request: path contains dot-segments", http.StatusBadRequest)
		return
	}
	if h.sem != nil {
		if !h.acquire(r.Context()) {
			if r.Context().Err() == nil {
				h.m.UpstreamErrors.Inc(h.name)
				h.logger.Warn("upstream connection limit reached; request rejected",
					"listener", h.name, "remote", r.RemoteAddr, "limit", cap(h.sem))
			}
			// Always write a status, never net/http's implicit 200: a
			// client that half-closed may still be reading.
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		defer func() { <-h.sem }()
	}
	h.rp.ServeHTTP(w, r)
	if ib != nil {
		ib.completed = true // not reached when ReverseProxy aborts (panics with ErrAbortHandler)
	}
}

func (h *httpHandler) acquire(ctx context.Context) bool {
	select {
	case h.sem <- struct{}{}:
		return true
	default:
	}
	var timeout <-chan time.Time
	if h.queueWait > 0 {
		t := time.NewTimer(h.queueWait)
		defer t.Stop()
		timeout = t.C
	}
	select {
	case h.sem <- struct{}{}:
		return true
	case <-timeout:
		return false
	case <-ctx.Done():
		return false
	}
}

func (h *httpHandler) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	if b, ok := r.Body.(*idleBody); ok && b.timedOut.Load() {
		// The client stopped sending its request body: not an upstream
		// failure. The idleWriter adds "Connection: close" because the rest
		// of the body is still unread.
		h.logger.Debug("client request body stalled; request aborted", "listener", h.name,
			"remote", r.RemoteAddr, "idle_timeout", h.bodyIdle)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusRequestTimeout)
		return
	}
	status := http.StatusBadGateway
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		status = http.StatusGatewayTimeout
	}
	if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		// The client went away or half-closed: not an upstream failure, so
		// no log or metric, but still write a status (never an implicit
		// 200 OK); a half-closed client may still be reading.
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(status)
		return
	}
	h.m.UpstreamErrors.Inc(h.name)
	h.logger.Warn("upstream request failed",
		"listener", h.name,
		"remote", r.RemoteAddr,
		"method", logsafe.String(r.Method, 16),
		"path", logsafe.String(r.URL.Path, 256),
		"status", status,
		"error", logsafe.String(err.Error(), 300))
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

// pathHasDotSegment reports whether an escaped request path contains a "."
// or ".." segment in any encoding an upstream might resolve: plain,
// percent-encoded (%2e), hidden behind an encoded separator (..%2f, ..%5c)
// or followed by a path parameter (..;x, as resolved by some Java servers).
// Such requests are refused so the configured upstream path prefix is a real
// boundary. Standards-compliant clients normalize dot-segments before
// sending, so legitimate traffic is unaffected.
func pathHasDotSegment(escaped string) bool {
	if !strings.Contains(escaped, ".") && !strings.Contains(strings.ToLower(escaped), "%2e") {
		return false // fast path
	}
	for _, seg := range strings.Split(escaped, "/") {
		dec, err := url.PathUnescape(seg)
		if err != nil {
			return true // malformed escapes are refused too
		}
		for _, piece := range strings.FieldsFunc(dec, func(r rune) bool { return r == '/' || r == '\\' }) {
			if i := strings.IndexByte(piece, ';'); i >= 0 {
				piece = piece[:i]
			}
			if piece == "." || piece == ".." {
				return true
			}
		}
	}
	return false
}

// rcGuard serializes all ResponseController calls of one request and
// applies the read-deadline policy:
//
//   - Around each request-body read: deadline now+idle, cleared afterwards
//     (on HTTP/2 a stream deadline fires even when no read is pending).
//   - Once the body reached EOF on HTTP/1, net/http reads the connection in
//     the background; the read deadline is cleared and never set again.
//   - "Drain mode" (HTTP/1, body not finished, response or close started):
//     net/http may still read up to 256 KiB of leftover body before closing
//     the connection; the deadline is pinned to drainUntil so that read is
//     bounded instead of blocking forever on a stalled client.
//   - After finish() (deferred in ServeHTTP, so it runs before net/http
//     tears the response writer down), no call reaches the controller.
type rcGuard struct {
	mu         sync.Mutex
	rc         *http.ResponseController
	http1      bool
	finished   bool
	eof        bool
	drain      bool
	aborting   bool      // HTTP/1: finishHTTP1 is failing reads (see abortRead)
	abortAt    time.Time // HTTP/1: latest deadline for reads (see limitRead)
	drainUntil time.Time
	readLimit  time.Time // http.read_timeout hard cap (zero = none)
	writeLimit time.Time // http.write_timeout hard cap (zero = none)
}

// capped returns the earlier of t and limit; a zero value means "none".
func capped(t, limit time.Time) time.Time {
	if limit.IsZero() || (!t.IsZero() && t.Before(limit)) {
		return t
	}
	return limit
}

func (g *rcGuard) finish() {
	g.mu.Lock()
	g.finished = true
	g.mu.Unlock()
}

// beforeRead arms the read deadline for one body read.
func (g *rcGuard) beforeRead(idle time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished || g.eof {
		return
	}
	t := time.Now().Add(idle)
	if g.drain && g.drainUntil.Before(t) {
		t = g.drainUntil
	}
	if g.aborting {
		t = time.Unix(1, 0)
	} else if !g.abortAt.IsZero() && g.abortAt.Before(t) {
		t = g.abortAt
	}
	_ = g.rc.SetReadDeadline(capped(t, g.readLimit))
}

// limitRead gives a pending body read, and any read armed after it, at most
// grace (and never past the drain bound) to complete. Unlike abortRead it
// does not fail an actively progressing read, which matters for chunked
// bodies: net/http's chunked reader keeps a read error for good, which
// would make its later bounded drain end at once.
func (g *rcGuard) limitRead(grace time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.abortAt = time.Now().Add(grace)
	if g.drain && g.drainUntil.Before(g.abortAt) {
		g.abortAt = g.drainUntil
	}
	if !g.finished && !g.eof {
		_ = g.rc.SetReadDeadline(capped(g.abortAt, g.readLimit))
	}
}

// afterRead disarms it, or keeps the drain bound in drain mode.
func (g *rcGuard) afterRead() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished || g.eof {
		return
	}
	if g.drain {
		_ = g.rc.SetReadDeadline(capped(g.drainUntil, g.readLimit))
	} else {
		_ = g.rc.SetReadDeadline(g.readLimit) // zero, or the hard cap
	}
}

// setEOF records that the whole body was read and clears the deadline.
func (g *rcGuard) setEOF() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.eof {
		return
	}
	g.eof = true
	if !g.finished {
		_ = g.rc.SetReadDeadline(time.Time{})
	}
}

// startDrain enters drain mode on HTTP/1 if body bytes may still be unread.
// It reports whether it did, in which case the connection must not be
// reused ("Connection: close").
func (g *rcGuard) startDrain(idle time.Duration) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.http1 || g.eof || g.finished {
		return false
	}
	if !g.drain {
		g.drain = true
		g.drainUntil = time.Now().Add(idle)
	}
	_ = g.rc.SetReadDeadline(capped(g.drainUntil, g.readLimit))
	return true
}

// abortRead makes a pending body read, and any read armed after it, fail at
// once. The caller re-pins the bound with startDrain or expireRead.
func (g *rcGuard) abortRead() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.aborting = true
	if !g.finished && !g.eof {
		_ = g.rc.SetReadDeadline(time.Unix(1, 0))
	}
}

// expireRead makes any further read on the connection fail at once.
func (g *rcGuard) expireRead() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.finished && !g.eof {
		_ = g.rc.SetReadDeadline(time.Now())
	}
}

func (g *rcGuard) setWriteDeadline(t time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.finished {
		// A zero t ("disarm") restores the write_timeout cap, if any.
		_ = g.rc.SetWriteDeadline(capped(t, g.writeLimit))
	}
}

func (g *rcGuard) flush() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.finished {
		return http.ErrHandlerTimeout
	}
	return g.rc.Flush()
}

// idleBody bounds each read of the request body by the idle timeout, so a
// client that stops sending is cut off while a slow but progressing upload
// continues. It may be read and closed from the upstream transport's
// goroutine, also after the handler has returned; all deadline changes go
// through the guard.
//
// On HTTP/1, Close never reads or blocks: it marks the body closed and
// starts the drain bound. Leftover bytes are discarded by net/http after it
// has completed the response (see finishHTTP1), so an early upstream reply
// (401/413, also to an Expect: 100-continue request whose body never comes)
// reaches the client at once, with or without a Content-Length.
type idleBody struct {
	body     io.ReadCloser
	g        *rcGuard
	idle     time.Duration
	http1    bool
	timedOut atomic.Bool // a proxying read stalled (the client stopped sending)
	closed   atomic.Bool // HTTP/1: Close was called; reads are refused
	readMu   sync.Mutex  // HTTP/1: held across each Read so finishHTTP1 can wait one out
	// completed is set (handler goroutine only) when ReverseProxy returned
	// normally, i.e. the response is complete and worth draining for.
	completed bool
}

func (b *idleBody) Read(p []byte) (int, error) {
	if b.http1 {
		b.readMu.Lock()
		defer b.readMu.Unlock()
		if b.closed.Load() {
			return 0, http.ErrBodyReadAfterClose
		}
	}
	n, err := b.readRaw(p)
	if err != nil && err != io.EOF {
		var ne net.Error
		// A read that finishHTTP1 aborted after Close is not a client stall.
		if errors.As(err, &ne) && ne.Timeout() && !(b.http1 && b.closed.Load()) {
			b.timedOut.Store(true)
		}
	}
	return n, err
}

func (b *idleBody) readRaw(p []byte) (int, error) {
	b.g.beforeRead(b.idle)
	n, err := b.body.Read(p)
	if err == io.EOF {
		b.g.setEOF()
		return n, err
	}
	b.g.afterRead()
	return n, err
}

func (b *idleBody) Close() error {
	if b.http1 {
		b.closed.Store(true)
		b.g.startDrain(b.idle)
		return nil
	}
	return b.body.Close()
}

// finishGrace is how long finishHTTP1 lets a transport read that is still
// in flight on the client complete before handing the connection back to
// net/http, when net/http still has to write the end of the reply.
const finishGrace = 100 * time.Millisecond

// finishHTTP1 runs in the handler goroutine before ServeHTTP returns. If the
// body was handed to ReverseProxy and closed before EOF, it does not read the
// leftover bytes itself: net/http's finishRequest completes the response
// (for a reply without Content-Length, the last chunk) and then discards at
// most 256 KiB of leftover body under the drain bound.
//
// A transport read may still be in flight on the client. It must be over
// before ServeHTTP returns, because finishRequest's abortPendingRead would
// otherwise clear the read deadline and leave net/http's drain unbounded.
// After a normally completed response finishHTTP1 flushes it first. Then:
//   - If the reply is complete (a Content-Length, 0 included, written in
//     full, or a 204/304; see idleWriter.complete), the client already has
//     all of it, so the in-flight read may run on under the drain bound
//     (body_idle_timeout, and the read_timeout cap). The read is not
//     interrupted, so a chunked body's reader stays usable and net/http's
//     drain discards the leftover bytes as for a Content-Length body, also
//     for a slow uploader.
//   - Otherwise (no Content-Length, a HEAD reply with one, a failed flush)
//     net/http may still have to write the end of the reply, so the read
//     gets at most finishGrace. If it fails, net/http's chunked reader keeps
//     the error and the connection is closed without draining: a chunked
//     uploader whose next TLS record takes longer than finishGrace can see a
//     reset.
//
// After an aborted response or a client stall the read is failed at once.
// Then the drain bound is re-pinned (or expired). The connection is not
// reused: "Connection: close" was added when the response started with body
// bytes unread.
func (b *idleBody) finishHTTP1(iw *idleWriter) {
	if !b.closed.Load() || !b.g.startDrain(b.idle) {
		// Body never handed over (early 400/503), EOF reached, or the
		// connection was hijacked (the guard is finished).
		return
	}
	if b.completed && !b.timedOut.Load() {
		// Deliver what is buffered before waiting. If that completes the
		// reply (see idleWriter.complete), nothing is left for net/http to
		// write: the in-flight read may run on under the drain bound
		// (startDrain above already capped it). Otherwise net/http may
		// still have to write the end of the reply, so the read gets only
		// finishGrace.
		if err := iw.FlushError(); err != nil || !iw.complete() {
			b.g.limitRead(finishGrace)
		}
	} else {
		b.g.abortRead()
	}
	b.readMu.Lock() // Read refuses once closed: no read starts after this
	b.readMu.Unlock()
	if b.timedOut.Load() || !b.completed {
		// The client already stalled for a full idle period, or the
		// response was aborted (net/http closes the connection after its
		// recovery drain): do not make anyone wait for leftover bytes.
		b.g.expireRead()
	} else {
		b.g.startDrain(b.idle)
	}
}

// idleWriter bounds each write and flush of the response by the idle
// timeout, so a client that stops reading is cut off, while long downloads
// and quiet streams (SSE, long-poll) keep working: the deadline is armed only
// while a write is pending. Unwrap lets ReverseProxy reach the original
// writer to hijack for WebSocket upgrades (net/http clears connection
// deadlines on hijack).
//
// When the response starts while request-body bytes may still be unread
// (an early upstream reply, or an error response from the proxy), it adds
// "Connection: close" so the leftover bytes are never parsed as another
// request, and bounds net/http's drain of them.
type idleWriter struct {
	http.ResponseWriter
	g           *rcGuard
	idle        time.Duration
	wroteHeader bool
	// Final (>= 200) response only, handler goroutine only: its status, the
	// declared Content-Length (-1 if none) and the body bytes written so far.
	status  int
	cl      int64
	written int64
}

// complete reports whether, once flushed, nothing is left for net/http to
// write for the final response: it has no body (204, 304), or it declared a
// Content-Length (0 included) and all of it has been written. net/http
// chunks neither, so there is no final chunk. A HEAD response with a
// non-zero Content-Length counts as incomplete (conservative).
func (w *idleWriter) complete() bool {
	if !w.wroteHeader {
		return false
	}
	if w.status == http.StatusNoContent || w.status == http.StatusNotModified {
		return true
	}
	return w.cl >= 0 && w.written == w.cl
}

func (w *idleWriter) WriteHeader(code int) {
	if !w.wroteHeader && code >= 200 {
		w.wroteHeader = true
		w.status = code
		w.cl = -1
		if v, err := strconv.ParseInt(w.Header().Get("Content-Length"), 10, 64); err == nil && v >= 0 {
			w.cl = v
		}
		if code != http.StatusSwitchingProtocols && w.g.startDrain(w.idle) {
			w.Header().Set("Connection", "close")
		}
	}
	w.g.setWriteDeadline(time.Now().Add(w.idle))
	w.ResponseWriter.WriteHeader(code)
	w.g.setWriteDeadline(time.Time{})
}

func (w *idleWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	w.g.setWriteDeadline(time.Now().Add(w.idle))
	n, err := w.ResponseWriter.Write(p)
	w.written += int64(n)
	if err == nil {
		w.g.setWriteDeadline(time.Time{})
	}
	return n, err
}

func (w *idleWriter) FlushError() error {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	w.g.setWriteDeadline(time.Now().Add(w.idle))
	err := w.g.flush()
	if err == nil {
		w.g.setWriteDeadline(time.Time{})
	}
	return err
}

// armFinalFlush bounds the flush net/http performs after the handler returns
// (HTTP/1 only; net/http clears the deadline afterwards).
func (w *idleWriter) armFinalFlush() { w.g.setWriteDeadline(time.Now().Add(w.idle)) }

func (w *idleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack is found by ReverseProxy's ResponseController before it unwraps.
// After a successful hijack (protocol switch) neither the response writer
// nor the connection deadlines may be touched again: finishing the guard
// turns every later guard call (transport body reads, finishHTTP1,
// armFinalFlush) into a no-op.
func (w *idleWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.g.finish()
	}
	return c, brw, err
}

// hstsWriter re-asserts Strict-Transport-Security on the final (non-1xx)
// status. It is the innermost wrapper, so every other wrapper's
// WriteHeader passes through it.
type hstsWriter struct {
	http.ResponseWriter
	v    string
	done bool
}

func (w *hstsWriter) WriteHeader(code int) {
	if !w.done && code >= 200 {
		w.done = true
		w.Header().Set("Strict-Transport-Security", w.v)
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *hstsWriter) Write(p []byte) (int, error) {
	if !w.done {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *hstsWriter) FlushError() error {
	if !w.done {
		w.WriteHeader(http.StatusOK)
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *hstsWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// httpServer serves one http-mode listener.
type httpServer struct {
	name   string
	ln     *tlsListener
	srv    *http.Server
	logger *slog.Logger
}

func newHTTPServer(l *config.Listener, ln *tlsListener, h http.Handler, logger *slog.Logger) *httpServer {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: l.HTTP.ReadHeaderTimeout.D(),
		IdleTimeout:       l.HTTP.IdleTimeout.D(),
		ReadTimeout:       l.HTTP.ReadTimeout.D(),
		WriteTimeout:      l.HTTP.WriteTimeout.D(),
		MaxHeaderBytes:    l.HTTP.MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		// Go 1.25's bundled HTTP/2 server reads this despite the field's
		// "no effect yet" doc comment (http2fillNetHTTPServerConfig).
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: l.HTTP.MaxConcurrentStreams,
			WriteByteTimeout:     l.HTTP.BodyIdleTimeout.Get(),
		},
		// The TLS handshake is done by tlsListener; Serve receives
		// handshaken *tls.Conn values and negotiates HTTP/2 by ALPN.
	}
	if idle := l.HTTP.BodyIdleTimeout.Get(); idle > 0 {
		// After a hijack (WebSocket), net/http clears the connection's
		// deadlines and ReverseProxy copies with plain io.Copy. Bound every
		// later write to the client so a client that stops reading cannot
		// hold the tunnel, the upstream connection and its slot forever.
		// The hook runs after net/http has cleared the deadlines.
		srv.ConnState = func(c net.Conn, st http.ConnState) {
			if st != http.StateHijacked {
				return
			}
			if tc, ok := c.(*tls.Conn); ok {
				if raw, ok := tc.NetConn().(*trackedConn); ok {
					raw.writeIdle.Store(int64(idle))
				}
			}
		}
	}
	srv.SetKeepAlivesEnabled(true)
	return &httpServer{name: l.Name, ln: ln, srv: srv, logger: logger}
}

func (s *httpServer) Serve() error {
	err := s.srv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Shutdown stops accepting, lets in-flight requests and upgraded connections
// finish until ctx expires, then force-closes what remains.
func (s *httpServer) Shutdown(ctx context.Context) {
	_ = s.ln.Close()
	err := s.srv.Shutdown(ctx)
	if err == nil {
		err = s.ln.tracker.Wait(ctx) // hijacked (WebSocket) connections
	}
	if err != nil {
		_ = s.srv.Close()
		if n := s.ln.tracker.CloseAll(); n > 0 {
			s.logger.Warn("shutdown deadline reached; closed remaining connections", "listener", s.name, "connections", n)
		}
	}
}
