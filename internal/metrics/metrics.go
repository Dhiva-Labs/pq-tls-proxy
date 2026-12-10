// Package metrics is a minimal, dependency-free metrics registry that writes
// the Prometheus text exposition format (version 0.0.4).
//
// Only counters and gauges with string labels are supported. Label values
// used by pqproxy come from configuration (listener names) or from bounded
// server-side sets (key exchange group names, failure reasons), never from
// arbitrary client input, so cardinality is bounded.
package metrics

import (
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// ContentType is the HTTP Content-Type of the text exposition format.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Registry holds metric families in registration order.
type Registry struct {
	mu       sync.Mutex
	families []*family
	byName   map[string]*family
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byName: map[string]*family{}}
}

type family struct {
	name   string
	help   string
	typ    string
	labels []string

	mu      sync.Mutex
	samples map[string]*sample
}

type sample struct {
	values []string
	v      float64
}

func (r *Registry) register(name, help, typ string, labels []string) *family {
	r.mu.Lock()
	defer r.mu.Unlock()
	if f, ok := r.byName[name]; ok {
		if f.typ != typ || strings.Join(f.labels, ",") != strings.Join(labels, ",") {
			panic("metrics: conflicting registration for " + name)
		}
		return f
	}
	f := &family{name: name, help: help, typ: typ, labels: labels, samples: map[string]*sample{}}
	r.families = append(r.families, f)
	r.byName[name] = f
	return f
}

func (f *family) add(delta float64, set bool, values []string) {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s expects %d label values, got %d", f.name, len(f.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	f.mu.Lock()
	s, ok := f.samples[key]
	if !ok {
		s = &sample{values: append([]string(nil), values...)}
		f.samples[key] = s
	}
	if set {
		s.v = delta
	} else {
		s.v += delta
	}
	f.mu.Unlock()
}

func (f *family) get(values []string) float64 {
	key := strings.Join(values, "\xff")
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.samples[key]; ok {
		return s.v
	}
	return 0
}

// CounterVec is a monotonically increasing counter with labels.
type CounterVec struct{ f *family }

// Counter registers (or returns the existing) counter family.
func (r *Registry) Counter(name, help string, labels ...string) *CounterVec {
	return &CounterVec{r.register(name, help, "counter", labels)}
}

// Inc increments the counter for the given label values by one.
func (c *CounterVec) Inc(values ...string) { c.f.add(1, false, values) }

// Add adds a non-negative delta.
func (c *CounterVec) Add(delta float64, values ...string) {
	if delta < 0 {
		panic("metrics: counter cannot decrease")
	}
	c.f.add(delta, false, values)
}

// Value returns the current value (for tests).
func (c *CounterVec) Value(values ...string) float64 { return c.f.get(values) }

// GaugeVec is a value that can go up and down, with labels.
type GaugeVec struct{ f *family }

// Gauge registers (or returns the existing) gauge family.
func (r *Registry) Gauge(name, help string, labels ...string) *GaugeVec {
	return &GaugeVec{r.register(name, help, "gauge", labels)}
}

// Inc adds one.
func (g *GaugeVec) Inc(values ...string) { g.f.add(1, false, values) }

// Dec subtracts one.
func (g *GaugeVec) Dec(values ...string) { g.f.add(-1, false, values) }

// Set sets the value.
func (g *GaugeVec) Set(v float64, values ...string) { g.f.add(v, true, values) }

// Value returns the current value (for tests).
func (g *GaugeVec) Value(values ...string) float64 { return g.f.get(values) }

// WriteText writes all metrics in the Prometheus text format.
func (r *Registry) WriteText(w io.Writer) error {
	r.mu.Lock()
	fams := append([]*family(nil), r.families...)
	r.mu.Unlock()

	var b strings.Builder
	for _, f := range fams {
		f.mu.Lock()
		samples := make([]sample, 0, len(f.samples))
		for _, s := range f.samples {
			samples = append(samples, *s)
		}
		f.mu.Unlock()
		sort.Slice(samples, func(i, j int) bool {
			return strings.Join(samples[i].values, "\xff") < strings.Join(samples[j].values, "\xff")
		})

		fmt.Fprintf(&b, "# HELP %s %s\n", f.name, escapeHelp(f.help))
		fmt.Fprintf(&b, "# TYPE %s %s\n", f.name, f.typ)
		for _, s := range samples {
			b.WriteString(f.name)
			if len(f.labels) > 0 {
				b.WriteByte('{')
				for i, ln := range f.labels {
					if i > 0 {
						b.WriteByte(',')
					}
					b.WriteString(ln)
					b.WriteString(`="`)
					b.WriteString(escapeLabel(s.values[i]))
					b.WriteByte('"')
				}
				b.WriteByte('}')
			}
			b.WriteByte(' ')
			b.WriteString(formatFloat(s.v))
			b.WriteByte('\n')
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }
func escapeHelp(s string) string  { return helpEscaper.Replace(s) }

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
