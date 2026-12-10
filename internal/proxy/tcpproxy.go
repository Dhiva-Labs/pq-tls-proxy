package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/logsafe"
)

// tcpServer serves one tcp-mode listener: TLS is terminated by tlsListener
// and the decrypted byte stream is copied to a plain TCP upstream.
type tcpServer struct {
	name          string
	ln            *tlsListener
	upstream      string
	dialTimeout   time.Duration
	idleTimeout   time.Duration
	proxyProtocol bool
	logger        *slog.Logger
	m             *Metrics

	// mu guards closing, forced, upConns and wg.Add.
	mu      sync.Mutex
	closing bool // no new streams are started
	forced  bool // the shutdown deadline passed; streams are being closed
	upConns map[net.Conn]struct{}
	wg      sync.WaitGroup

	forceCtx    context.Context // canceled at the shutdown deadline
	forceCancel context.CancelFunc
}

func newTCPServer(l *config.Listener, ln *tlsListener, logger *slog.Logger, m *Metrics) *tcpServer {
	ctx, cancel := context.WithCancel(context.Background())
	return &tcpServer{
		forceCtx:      ctx,
		forceCancel:   cancel,
		name:          l.Name,
		ln:            ln,
		upstream:      l.Upstream,
		dialTimeout:   l.TCP.DialTimeout.D(),
		idleTimeout:   l.TCP.IdleTimeout.Get(),
		proxyProtocol: l.TCP.ProxyProtocol,
		logger:        logger,
		m:             m,
		upConns:       map[net.Conn]struct{}{},
	}
}

func (s *tcpServer) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			abortConn(c) // refused stream: not an authenticated empty reply
			continue
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.handle(c)
		}()
	}
}

func (s *tcpServer) handle(client net.Conn) {
	defer client.Close()
	d := net.Dialer{Timeout: s.dialTimeout, KeepAlive: 30 * time.Second}
	up, err := d.DialContext(s.forceCtx, "tcp", s.upstream)
	if err != nil {
		s.m.UpstreamErrors.Inc(s.name)
		s.logger.Warn("upstream dial failed", "listener", s.name, "remote", client.RemoteAddr().String(),
			"error", logsafe.String(err.Error(), 300))
		abortConn(client) // not an authenticated empty reply: RST, no close_notify
		return
	}
	if !s.trackUpstream(up) {
		abortConn(up)
		abortConn(client)
		return
	}
	defer s.untrackUpstream(up)
	defer up.Close()

	if s.proxyProtocol {
		hdr := proxyV1Header(client.RemoteAddr(), client.LocalAddr())
		_ = up.SetWriteDeadline(time.Now().Add(s.dialTimeout))
		if _, err := io.WriteString(up, hdr); err != nil {
			s.m.UpstreamErrors.Inc(s.name)
			s.logger.Warn("writing PROXY header failed", "listener", s.name, "error", err)
			abortConn(up)
			abortConn(client)
			return
		}
		_ = up.SetWriteDeadline(time.Time{})
	}

	start := time.Now()
	in, out := pipe(client, up, s.idleTimeout)
	s.logger.Debug("tcp stream closed", "listener", s.name, "remote", client.RemoteAddr().String(),
		"bytes_from_client", in, "bytes_to_client", out, "duration", time.Since(start).Round(time.Millisecond))
}

func (s *tcpServer) trackUpstream(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.forced {
		return false
	}
	s.upConns[c] = struct{}{}
	return true
}

func (s *tcpServer) untrackUpstream(c net.Conn) {
	s.mu.Lock()
	delete(s.upConns, c)
	s.mu.Unlock()
}

// Shutdown stops accepting, waits for streams to finish until ctx expires,
// then force-closes both sides of the remaining streams.
func (s *tcpServer) Shutdown(ctx context.Context) {
	defer s.forceCancel()
	_ = s.ln.Close()
	s.mu.Lock()
	s.closing = true
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return
	case <-ctx.Done():
	}
	s.forceCancel()
	s.mu.Lock()
	s.forced = true
	for c := range s.upConns {
		abortConn(c) // a cut stream is not a clean end: RST, not FIN
	}
	s.mu.Unlock()
	if n := s.ln.tracker.CloseAll(); n > 0 {
		s.logger.Warn("shutdown deadline reached; closed remaining connections", "listener", s.name, "connections", n)
	}
	<-done
}

type closeWriter interface{ CloseWrite() error }

// truncatedTLS reports whether c is a TLS conn whose peer stopped sending
// without close_notify (crash, kill or an injected FIN). Such an end is
// treated as an abort, never passed on as a clean half-close.
func truncatedTLS(c net.Conn) bool {
	tc, ok := c.(*tls.Conn)
	if !ok {
		return false
	}
	t, ok := tc.NetConn().(*trackedConn)
	return ok && t.sawEOF.Load()
}

// abortConn closes c without a TLS close_notify and, for TCP, with a reset
// (SO_LINGER 0) instead of a FIN. Closing through the wrapper chain still
// releases the connection tracker, slot and gauge.
func abortConn(c net.Conn) {
	closer := c
	if tc, ok := c.(*tls.Conn); ok {
		closer = tc.NetConn() // bypass close_notify
	}
	raw := closer
	if t, ok := raw.(*trackedConn); ok {
		raw = t.Conn
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = closer.Close()
}

// maxHalfCloseLinger bounds how long a stream may stay half-closed (one side
// has finished sending) without any data moving in the remaining direction.
// It also bounds a single blocked write when idle_timeout is disabled.
const maxHalfCloseLinger = 60 * time.Second

// pipe copies in both directions until both directions have finished.
//
//   - A clean EOF on one side is propagated as a half-close (TLS close_notify
//     or TCP FIN). From the TLS client, only a close_notify counts as clean;
//     a bare TCP EOF without it is an abort and the other direction may continue, but only while it
//     keeps moving data: it is cut off after min(idle, 60s) of inactivity.
//   - Any other outcome (reset, failed write, idle timeout, linger cut-off)
//     aborts both sides: no TLS close_notify and a TCP reset, so peers can
//     tell a truncated stream from a clean end of data.
//   - With idle > 0, the stream is aborted once neither direction has moved
//     data for that long.
//   - Every write has a deadline (idle, or 60s when idle is 0), so a peer that
//     stops reading cannot block the stream forever.
func pipe(client, upstream net.Conn, idle time.Duration) (fromClient, toClient int64) {
	linger := maxHalfCloseLinger
	if idle > 0 && idle < linger {
		linger = idle
	}
	return pipeWith(client, upstream, idle, linger)
}

func pipeWith(client, upstream net.Conn, idle, linger time.Duration) (fromClient, toClient int64) {
	writeTimeout := idle
	if writeTimeout <= 0 {
		writeTimeout = linger
	}
	var last atomic.Int64
	last.Store(time.Now().UnixNano())

	var mu sync.Mutex // guards halfClosed together with read-deadline updates
	halfClosed := false
	armRead := func(src net.Conn) {
		mu.Lock()
		t := idle
		if halfClosed && (t <= 0 || linger < t) {
			t = linger
		}
		if t > 0 {
			_ = src.SetReadDeadline(time.Now().Add(t))
		} else {
			_ = src.SetReadDeadline(time.Time{})
		}
		mu.Unlock()
	}
	isHalfClosed := func() bool { mu.Lock(); defer mu.Unlock(); return halfClosed }

	// copyDir returns true on a clean EOF from src.
	copyDir := func(dst, src net.Conn, n *int64) bool {
		buf := make([]byte, 32<<10)
		for {
			armRead(src)
			nr, rerr := src.Read(buf)
			if nr > 0 {
				last.Store(time.Now().UnixNano())
				_ = dst.SetWriteDeadline(time.Now().Add(writeTimeout))
				nw, werr := dst.Write(buf[:nr])
				*n += int64(nw)
				if werr != nil {
					return false
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					return true
				}
				var ne net.Error
				if idle > 0 && !isHalfClosed() && errors.As(rerr, &ne) && ne.Timeout() &&
					time.Since(time.Unix(0, last.Load())) < idle {
					continue // the other direction is active
				}
				return false
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	run := func(dst, src, otherSrc net.Conn, n *int64) {
		defer wg.Done()
		if !copyDir(dst, src, n) || truncatedTLS(src) {
			// Error, timeout or cut-off: abort both sides so neither peer
			// mistakes the truncated stream for a clean end of data.
			abortConn(client)
			abortConn(upstream)
			return
		}
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		mu.Lock()
		if !halfClosed {
			halfClosed = true
			// Re-arm the other direction's pending read so it gets the
			// full linger counted from the half-close (linger <= idle).
			_ = otherSrc.SetReadDeadline(time.Now().Add(linger))
		}
		mu.Unlock()
	}
	go run(upstream, client, upstream, &fromClient)
	go run(client, upstream, client, &toClient)
	wg.Wait()
	return fromClient, toClient
}

// proxyV1Header returns a PROXY protocol version 1 header describing the
// client (src) and the address it connected to (dst).
func proxyV1Header(src, dst net.Addr) string {
	s, ok1 := tcpAddrPort(src)
	d, ok2 := tcpAddrPort(dst)
	if !ok1 || !ok2 {
		return "PROXY UNKNOWN\r\n"
	}
	sa, da := s.Addr().Unmap(), d.Addr().Unmap()
	proto := "TCP4"
	if !sa.Is4() || !da.Is4() {
		proto = "TCP6"
		sa = netip.AddrFrom16(sa.As16())
		da = netip.AddrFrom16(da.As16())
	}
	return "PROXY " + proto + " " + sa.WithZone("").String() + " " + da.WithZone("").String() + " " +
		itoa(s.Port()) + " " + itoa(d.Port()) + "\r\n"
}

func tcpAddrPort(a net.Addr) (netip.AddrPort, bool) {
	ta, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := ta.AddrPort()
	return ap, ap.IsValid()
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }
