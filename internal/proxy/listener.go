package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/logsafe"
)

// tlsListener accepts TCP connections, performs the TLS handshake in a
// per-connection goroutine bounded by a handshake timeout, enforces the
// connection limit and the post-quantum policy, records metrics and logs,
// and hands fully handshaken *tls.Conn values to Accept callers.
//
// Accept returns the *tls.Conn itself (not a wrapper) so that net/http
// recognises it, populates Request.TLS and negotiates HTTP/2 via ALPN. The
// accounting wrapper sits underneath, around the raw TCP connection.
type tlsListener struct {
	name      string
	raw       net.Listener
	cfg       *tls.Config
	hsTimeout time.Duration
	requirePQ bool
	logger    *slog.Logger
	m         *Metrics

	sem     chan struct{} // connection slots
	ready   chan net.Conn
	done    chan struct{}
	closeMu sync.Once
	ctx     context.Context
	cancel  context.CancelFunc
	loopWG  sync.WaitGroup
	hsWG    sync.WaitGroup // handshake goroutines (Add only from acceptLoop)

	tracker *connTracker
}

func newTLSListener(name string, raw net.Listener, cfg *tls.Config, hsTimeout time.Duration,
	maxConns int, requirePQ bool, logger *slog.Logger, m *Metrics) *tlsListener {
	ctx, cancel := context.WithCancel(context.Background())
	l := &tlsListener{
		name:      name,
		raw:       raw,
		cfg:       cfg,
		hsTimeout: hsTimeout,
		requirePQ: requirePQ,
		logger:    logger,
		m:         m,
		sem:       make(chan struct{}, maxConns),
		ready:     make(chan net.Conn),
		done:      make(chan struct{}),
		ctx:       ctx,
		cancel:    cancel,
		tracker:   newConnTracker(),
	}
	// Initialise the gauge before the accept goroutine exists: setting it
	// afterwards could overwrite the count of a connection that was already
	// waiting in the backlog and leave the gauge permanently negative.
	m.ActiveConnections.Set(0, name)
	l.loopWG.Add(1)
	go l.acceptLoop()
	return l
}

func (l *tlsListener) acceptLoop() {
	defer l.loopWG.Done()
	var backoff time.Duration
	for {
		// Acquire a connection slot before accepting. When the limit is
		// reached new connections wait in the kernel backlog.
		select {
		case l.sem <- struct{}{}:
		case <-l.done:
			return
		}
		c, err := l.raw.Accept()
		if err != nil {
			<-l.sem
			select {
			case <-l.done:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Temporary errors such as EMFILE: back off and retry.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			l.logger.Error("accept failed; retrying", "listener", l.name, "error", err, "retry_in", backoff)
			select {
			case <-time.After(backoff):
			case <-l.done:
				return
			}
			continue
		}
		backoff = 0
		l.m.ActiveConnections.Inc(l.name)
		tc := l.tracker.track(c, func() {
			<-l.sem
			l.m.ActiveConnections.Dec(l.name)
		})
		l.hsWG.Add(1)
		go func() {
			defer l.hsWG.Done()
			l.handshake(tc)
		}()
	}
}

func (l *tlsListener) handshake(raw *trackedConn) {
	conn := tls.Server(raw, l.cfg)
	remote := raw.RemoteAddr().String()

	ctx, cancel := context.WithTimeout(l.ctx, l.hsTimeout)
	_ = raw.SetDeadline(time.Now().Add(l.hsTimeout))
	err := conn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		reason := classifyHandshakeError(err)
		l.m.HandshakeFailures.Inc(l.name, reason)
		// Connections that close or stall before completing a handshake
		// (TCP health checks, port scanners) are counted but logged only at
		// debug level so they cannot flood the logs.
		level := slog.LevelInfo
		switch reason {
		case "eof", "timeout", "shutdown":
			level = slog.LevelDebug
		}
		l.logger.Log(context.Background(), level, "tls handshake failed",
			"listener", l.name, "remote", remote, "reason", reason,
			"error", logsafe.String(err.Error(), 200))
		_ = conn.Close() // a shutdown cut was already made a reset (see Close)
		return
	}
	_ = raw.SetDeadline(time.Time{})
	raw.handshaking.Store(false)

	st := conn.ConnectionState()
	pq := IsPostQuantum(st.CurveID)
	group := GroupName(st.CurveID)

	// Defense in depth: in require mode the handshake can only negotiate the
	// hybrid group, but verify the outcome before any byte is proxied.
	if l.requirePQ && !pq {
		l.m.HandshakeFailures.Inc(l.name, "pq_required")
		l.logger.Warn("rejected connection without post-quantum key exchange",
			"listener", l.name, "remote", remote, "group", group)
		_ = conn.Close()
		return
	}
	l.m.Handshakes.Inc(l.name, group, boolLabel(pq))

	attrs := []any{
		"listener", l.name,
		"remote", remote,
		"sni", logsafe.String(st.ServerName, 253),
		"tls_version", tls.VersionName(st.Version),
		"cipher_suite", tls.CipherSuiteName(st.CipherSuite),
		"group", group,
		"pq", pq,
		"alpn", logsafe.String(st.NegotiatedProtocol, 32),
		"resumed", st.DidResume,
	}
	if len(st.PeerCertificates) > 0 {
		attrs = append(attrs, "client_cert_subject", logsafe.String(st.PeerCertificates[0].Subject.String(), 256))
	}
	l.logger.Info("tls handshake complete", attrs...)

	select {
	case l.ready <- conn:
	case <-l.done:
		abortConn(conn) // never served: a reset, not an authenticated empty stream
	}
}

// Accept returns the next fully handshaken connection.
func (l *tlsListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops accepting, aborts in-flight handshakes and closes the socket.
// Established connections are not affected.
func (l *tlsListener) Close() error {
	var err error
	l.closeMu.Do(func() {
		close(l.done)
		// Handshakes cut by the shutdown end with a reset, not a bare FIN:
		// crypto/tls closes the raw connection itself when its context is
		// cancelled, so SO_LINGER 0 must be set first.
		l.tracker.lingerZeroWhere(func(c *trackedConn) bool { return c.handshaking.Load() })
		l.cancel()
		err = l.raw.Close()
		l.loopWG.Wait()
		// No handshake goroutine can be started any more. Wait for the
		// running ones: they are cancelled through l.ctx, their raw reads
		// have the handshake deadline, and delivery gives up on l.done, so
		// this is bounded by the handshake timeout at worst. Close (and so
		// Shutdown) never returns with one still running.
		l.hsWG.Wait()
	})
	return err
}

func (l *tlsListener) Addr() net.Addr { return l.raw.Addr() }

func classifyHandshakeError(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "shutdown"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed):
		return "eof"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "no key exchanges supported"):
		return "no_shared_group"
	case strings.Contains(msg, "unsupported versions"), strings.Contains(msg, "protocol version"):
		return "version"
	case strings.Contains(msg, "certificate"):
		return "certificate"
	}
	return "error"
}

func boolLabel(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// connTracker tracks every accepted TCP connection so shutdown can wait for
// all of them (including hijacked WebSocket and raw TCP streams that
// http.Server does not track) and force-close stragglers.
type connTracker struct {
	mu    sync.Mutex
	conns map[*trackedConn]struct{}
	zero  chan struct{} // closed and replaced when count reaches 0
}

func newConnTracker() *connTracker {
	return &connTracker{conns: map[*trackedConn]struct{}{}}
}

func (t *connTracker) track(c net.Conn, onClose func()) *trackedConn {
	tc := &trackedConn{Conn: c, t: t, onClose: onClose}
	tc.handshaking.Store(true)
	t.mu.Lock()
	t.conns[tc] = struct{}{}
	t.mu.Unlock()
	return tc
}

func (t *connTracker) remove(tc *trackedConn) {
	t.mu.Lock()
	delete(t.conns, tc)
	if len(t.conns) == 0 && t.zero != nil {
		close(t.zero)
		t.zero = nil
	}
	t.mu.Unlock()
}

// Count returns the number of open connections.
func (t *connTracker) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}

// Wait blocks until no connections remain or ctx is done.
func (t *connTracker) Wait(ctx context.Context) error {
	t.mu.Lock()
	if len(t.conns) == 0 {
		t.mu.Unlock()
		return nil
	}
	if t.zero == nil {
		t.zero = make(chan struct{})
	}
	ch := t.zero
	t.mu.Unlock()
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// lingerZeroWhere sets SO_LINGER 0 (close sends a reset) on the tracked
// connections matching pred.
func (t *connTracker) lingerZeroWhere(pred func(*trackedConn) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for c := range t.conns {
		if pred(c) {
			if tcp, ok := c.Conn.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
		}
	}
}

// CloseAll force-closes every tracked connection and returns how many there
// were.
func (t *connTracker) CloseAll() int {
	t.mu.Lock()
	list := make([]*trackedConn, 0, len(t.conns))
	for c := range t.conns {
		list = append(list, c)
	}
	t.mu.Unlock()
	for _, c := range list {
		// A forced close is never a clean end: reset instead of FIN.
		if tcp, ok := c.Conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0)
		}
		_ = c.Close()
	}
	return len(list)
}

type trackedConn struct {
	net.Conn
	t       *connTracker
	once    sync.Once
	onClose func()

	// writeIdle (ns) bounds every write once set; used for hijacked
	// (WebSocket) connections, which net/http no longer times out.
	handshaking   atomic.Bool // the TLS handshake has not completed yet
	writeIdle     atomic.Int64
	writeTimedOut atomic.Bool // sticky, so the closing close_notify does not wait again
	// sawEOF records a raw TCP EOF. crypto/tls reports a bare EOF on a
	// record boundary as io.EOF, exactly like close_notify; after a real
	// close_notify it never reads the raw conn again. So sawEOF set means
	// "the peer stopped sending without close_notify".
	sawEOF atomic.Bool
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		c.sawEOF.Store(true)
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	idle := time.Duration(c.writeIdle.Load())
	if idle <= 0 {
		return c.Conn.Write(p)
	}
	if c.writeTimedOut.Load() {
		return 0, os.ErrDeadlineExceeded
	}
	_ = c.Conn.SetWriteDeadline(time.Now().Add(idle))
	n, err := c.Conn.Write(p)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			c.writeTimedOut.Store(true)
		}
		return n, err
	}
	_ = c.Conn.SetWriteDeadline(time.Time{})
	return n, nil
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		c.t.remove(c)
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
