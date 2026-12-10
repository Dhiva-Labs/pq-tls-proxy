package metrics

import (
	"strings"
	"sync"
	"testing"
)

func TestTextFormat(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("test_requests_total", "Requests.\nSecond line.", "listener", "code")
	g := r.Gauge("test_active", "Active.", "listener")
	plain := r.Gauge("test_up", "Up.")
	c.Inc("b", "200")
	c.Inc("a", "200")
	c.Add(2, "a", "200")
	c.Inc("a", `quote"back\slash`+"\nnl")
	g.Inc("x")
	g.Inc("x")
	g.Dec("x")
	plain.Set(1)

	var sb strings.Builder
	if err := r.WriteText(&sb); err != nil {
		t.Fatal(err)
	}
	want := `# HELP test_requests_total Requests.\nSecond line.
# TYPE test_requests_total counter
test_requests_total{listener="a",code="200"} 3
test_requests_total{listener="a",code="quote\"back\\slash\nnl"} 1
test_requests_total{listener="b",code="200"} 1
# HELP test_active Active.
# TYPE test_active gauge
test_active{listener="x"} 1
# HELP test_up Up.
# TYPE test_up gauge
test_up 1
`
	if got := sb.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestConcurrentUpdates(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("c_total", "c", "l")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				c.Inc("x")
				_ = r.WriteText(&strings.Builder{})
			}
		}()
	}
	wg.Wait()
	if v := c.Value("x"); v != 8000 {
		t.Fatalf("got %v", v)
	}
}

func TestMisuse(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("c_total", "c", "l")
	mustPanic(t, func() { c.Inc() })
	mustPanic(t, func() { c.Add(-1, "x") })
	mustPanic(t, func() { r.Gauge("c_total", "c", "l") })
	if r.Counter("c_total", "c", "l").f != c.f {
		t.Fatal("re-registration should return the same family")
	}
}

func mustPanic(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	f()
}
