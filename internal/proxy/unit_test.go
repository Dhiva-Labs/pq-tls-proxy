package proxy

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Dhiva-Labs/pq-tls-proxy/internal/certs"
	"github.com/Dhiva-Labs/pq-tls-proxy/internal/config"
)

func TestProxyV1Header(t *testing.T) {
	tcp := func(s string) *net.TCPAddr { a, _ := net.ResolveTCPAddr("tcp", s); return a }
	cases := []struct {
		src, dst net.Addr
		want     string
	}{
		{tcp("192.0.2.1:56324"), tcp("198.51.100.7:443"), "PROXY TCP4 192.0.2.1 198.51.100.7 56324 443\r\n"},
		{tcp("[2001:db8::1]:1000"), tcp("[2001:db8::2]:443"), "PROXY TCP6 2001:db8::1 2001:db8::2 1000 443\r\n"},
		{tcp("[::ffff:192.0.2.1]:1000"), tcp("[::ffff:192.0.2.2]:443"), "PROXY TCP4 192.0.2.1 192.0.2.2 1000 443\r\n"},
		{tcp("192.0.2.1:1000"), tcp("[2001:db8::2]:443"), "PROXY TCP6 ::ffff:192.0.2.1 2001:db8::2 1000 443\r\n"},
		{&net.UnixAddr{Name: "/x"}, tcp("192.0.2.2:443"), "PROXY UNKNOWN\r\n"},
	}
	for _, c := range cases {
		if got := proxyV1Header(c.src, c.dst); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestServerTLSPolicy(t *testing.T) {
	cert, err := certs.SelfSigned([]string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	store := certs.NewStatic("t", cert)

	l := &config.Listener{Mode: config.ModeHTTP, TLS: config.TLS{MinVersion: config.TLS13, PQMode: config.PQPrefer}}
	c := buildServerTLS(l, store, nil)
	if c.MinVersion != tls.VersionTLS13 || c.CurvePreferences[0] != tls.X25519MLKEM768 || len(c.CurvePreferences) != 3 {
		t.Fatalf("prefer policy: %+v", c.CurvePreferences)
	}
	if len(c.NextProtos) != 2 || c.NextProtos[0] != "h2" || c.ClientAuth != tls.NoClientCert {
		t.Fatal("http mode ALPN / client auth")
	}

	l.TLS.PQMode = config.PQRequire
	c = buildServerTLS(l, store, nil)
	if len(c.CurvePreferences) != 1 || c.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatalf("require policy must offer only the hybrid group: %v", c.CurvePreferences)
	}

	l = &config.Listener{Mode: config.ModeTCP, TLS: config.TLS{MinVersion: config.TLS12, PQMode: config.PQPrefer}}
	c = buildServerTLS(l, store, nil)
	if c.MinVersion != tls.VersionTLS12 || len(c.CipherSuites) == 0 || c.NextProtos != nil {
		t.Fatal("tls 1.2 tcp policy")
	}
	for _, id := range c.CipherSuites {
		for _, s := range tls.InsecureCipherSuites() {
			if s.ID == id {
				t.Fatalf("insecure suite enabled: %s", s.Name)
			}
		}
	}
}

func TestSelfTestPQ(t *testing.T) {
	if err := SelfTestPQ(); err != nil {
		t.Fatal(err)
	}
}

func TestClassifyHandshakeError(t *testing.T) {
	cases := map[string]error{
		"eof":             io.EOF,
		"no_shared_group": errors.New("tls: no key exchanges supported by both client and server"),
		"version":         errors.New("tls: client offered only unsupported versions: [303]"),
		"error":           errors.New("tls: something else"),
	}
	for want, err := range cases {
		if got := classifyHandshakeError(err); got != want {
			t.Errorf("%v: got %s want %s", err, got, want)
		}
	}
}

func TestPipeIdleTimeout(t *testing.T) {
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	defer a1.Close()
	defer b2.Close()
	done := make(chan struct{})
	go func() {
		pipe(a2, b1, 150*time.Millisecond)
		a2.Close()
		b1.Close()
		close(done)
	}()
	// Activity in one direction keeps the stream open past the timeout.
	go func() { _, _ = io.Copy(io.Discard, b2) }()
	for i := 0; i < 5; i++ {
		if _, err := a1.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("stream closed while active")
	default:
	}
	// Then idle: closed.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle stream not closed")
	}
}
