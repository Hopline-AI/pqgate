package main

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
)

// metrics is a small Prometheus text-format registry: counters and histograms kept in maps,
// plus collectors that report gauges at scrape time.
type metrics struct {
	mu         sync.Mutex
	families   map[string]*family
	collectors []collector
}

type family struct {
	typ, help string
	vals      map[string]float64
	hists     map[string]*histogram
}

type histogram struct {
	counts []uint64
	sum    float64
	n      uint64
}

type sample struct {
	labels []string
	v      float64
}

type collector struct {
	name, typ, help string
	fn              func() []sample
}

var durationBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}

func newMetrics() *metrics {
	m := &metrics{families: map[string]*family{}}
	for _, f := range []struct{ name, typ, help string }{
		{"pqgate_build_info", "gauge", "Version, Go version and FIPS 140-3 mode of the running binary."},
		{"pqgate_handshakes_total", "counter", "Completed TLS handshakes by key exchange group; pq is true for post-quantum groups."},
		{"pqgate_handshake_failures_total", "counter", "Failed TLS handshakes by reason."},
		{"pqgate_connections_rejected_total", "counter", "Connections closed before forwarding: over the limit, a bad PROXY header, or no route."},
		{"pqgate_backend_errors_total", "counter", "Failed connections to a backend; the backend is skipped for 10 seconds."},
		{"pqgate_http_requests_total", "counter", "Proxied HTTP requests by status code."},
		{"pqgate_http_request_duration_seconds", "histogram", "Time to proxy an HTTP request, response body included."},
		{"pqgate_config_reloads_total", "counter", "Configuration reloads by result."},
	} {
		m.families[f.name] = &family{typ: f.typ, help: f.help, vals: map[string]float64{}, hists: map[string]*histogram{}}
	}
	return m
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func labelString(kv []string) string {
	var b strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		v := labelEscaper.Replace(kv[i+1])
		fmt.Fprintf(&b, `%s="%s"`, kv[i], v)
	}
	return b.String()
}

func (m *metrics) add(name string, v float64, labels ...string) {
	m.mu.Lock()
	m.families[name].vals[labelString(labels)] += v
	m.mu.Unlock()
}

func (m *metrics) set(name string, v float64, labels ...string) {
	m.mu.Lock()
	m.families[name].vals[labelString(labels)] = v
	m.mu.Unlock()
}

func (m *metrics) observe(name string, v float64, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f, ls := m.families[name], labelString(labels)
	h := f.hists[ls]
	if h == nil {
		h = &histogram{counts: make([]uint64, len(durationBuckets))}
		f.hists[ls] = h
	}
	for i, b := range durationBuckets {
		if v <= b {
			h.counts[i]++
		}
	}
	h.sum += v
	h.n++
}

func (m *metrics) collect(name, typ, help string, fn func() []sample) {
	m.collectors = append(m.collectors, collector{name, typ, help, fn})
}

func (m *metrics) write(w io.Writer) {
	type out struct {
		typ, help string
		lines     []string
	}
	all := map[string]*out{}
	m.mu.Lock()
	for name, f := range m.families {
		o := &out{typ: f.typ, help: f.help}
		for _, ls := range slices.Sorted(maps.Keys(f.vals)) {
			o.lines = append(o.lines, series(name, ls, f.vals[ls]))
		}
		for _, ls := range slices.Sorted(maps.Keys(f.hists)) {
			h := f.hists[ls]
			sep := ""
			if ls != "" {
				sep = ","
			}
			for i, b := range durationBuckets {
				o.lines = append(o.lines, series(name+"_bucket", ls+sep+fmt.Sprintf(`le="%g"`, b), float64(h.counts[i])))
			}
			o.lines = append(o.lines, series(name+"_bucket", ls+sep+`le="+Inf"`, float64(h.n)),
				series(name+"_sum", ls, h.sum), series(name+"_count", ls, float64(h.n)))
		}
		all[name] = o
	}
	collectors := slices.Clone(m.collectors)
	m.mu.Unlock()
	for _, c := range collectors {
		o := &out{typ: c.typ, help: c.help}
		for _, s := range c.fn() {
			o.lines = append(o.lines, series(c.name, labelString(s.labels), s.v))
		}
		slices.Sort(o.lines)
		all[c.name] = o
	}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		o := all[name]
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, o.help, name, o.typ)
		for _, l := range o.lines {
			fmt.Fprintln(w, l)
		}
	}
}

func series(name, labels string, v float64) string {
	if labels == "" {
		return fmt.Sprintf("%s %g", name, v)
	}
	return fmt.Sprintf("%s{%s} %g", name, labels, v)
}
