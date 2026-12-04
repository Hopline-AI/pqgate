package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"maps"
	"math"
	"net"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
)

// report is also the -format json output.
type report struct {
	Generated time.Time         `json:"generated"`
	Since     time.Time         `json:"since,omitzero"`
	From      time.Time         `json:"from,omitzero"`
	To        time.Time         `json:"to,omitzero"`
	Lines     int               `json:"lines_read"`
	Used      int               `json:"lines_used"`
	Skipped   int               `json:"lines_skipped"`
	Listeners []*listenerReport `json:"listeners"`
	byName    map[string]*listenerReport
}

type listenerReport struct {
	Name string `json:"name"`
	// Ready is true when no client peer or backend made a classical handshake, so -policy require would refuse none.
	Ready             bool        `json:"ready_to_require"`
	ClassicalClients  int         `json:"classical_clients"`
	ClassicalBackends int         `json:"classical_backends"`
	Client            *sideReport `json:"client,omitempty"`
	Backend           *sideReport `json:"backend,omitempty"`
}

type sideReport struct {
	Handshakes         int            `json:"handshakes"`
	PQ                 int            `json:"pq_handshakes"`
	PQPercent          float64        `json:"pq_percent"`
	Groups             map[string]int `json:"groups"`
	Versions           map[string]int `json:"versions"`
	Failures           map[string]int `json:"failures"`
	ClassicalPeerCount int            `json:"classical_peer_count"`
	ClassicalPeers     []*peerReport  `json:"classical_peers"` // most handshakes first, at most -top
	peers              map[string]*peerReport
}

// peerReport is a client IP, or a backend host:port, that made classical handshakes.
type peerReport struct {
	Peer        string    `json:"peer"`
	Handshakes  int       `json:"handshakes"`
	Groups      []string  `json:"groups"`
	SNI         []string  `json:"sni,omitempty"`
	ClientCerts []string  `json:"client_certs,omitempty"`
	LastSeen    time.Time `json:"last_seen,omitzero"`
}

type logLine struct {
	Time, Msg, Listener, Side, Addr, Version, Group, Reason, SNI string
	ClientCert                                                   string `json:"client_cert"`
	PQ                                                           bool
}

// runReport implements `pqgate report [-format text|json|html] [-since 24h|RFC3339] [-top 20] [file ...]`.
// With no files, or "-", it reads stdin. It returns the process exit code.
func runReport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "text, json or html")
	since := fs.String("since", "", "only count handshakes in the last duration (24h) or after an RFC 3339 time")
	top := fs.Int("top", 20, "classical peers to list per listener and side (0: all)")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: pqgate report [-format text|json|html] [-since 24h|RFC3339] [-top 20] [file ...]\n\n"+
			"Reads pqgate's JSON logs (stdin with no files, or -) and reports post-quantum coverage\n"+
			"and the peers that -policy require would refuse.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	write := map[string]func(io.Writer, *report) error{"text": writeText, "json": writeJSON, "html": writeHTML}[*format]
	if write == nil {
		fmt.Fprintf(stderr, "pqgate report: unknown -format %q: use text, json or html\n", *format)
		return 2
	}
	r := &report{Generated: time.Now(), byName: map[string]*listenerReport{}}
	if *since != "" {
		if d, err := time.ParseDuration(*since); err == nil {
			r.Since = r.Generated.Add(-d)
		} else if r.Since, err = time.Parse(time.RFC3339, *since); err != nil {
			fmt.Fprintf(stderr, "pqgate report: -since %q: want a duration such as 24h or an RFC 3339 time\n", *since)
			return 2
		}
	}
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, name := range files {
		if err := r.readFile(name, stdin); err != nil {
			fmt.Fprintln(stderr, "pqgate report:", err)
			return 1
		}
	}
	r.finish(*top)
	if err := write(stdout, r); err != nil {
		fmt.Fprintln(stderr, "pqgate report:", err)
		return 1
	}
	return 0
}

func (r *report) readFile(name string, stdin io.Reader) error {
	in := stdin
	if name != "-" {
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			r.line(sc.Bytes())
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (r *report) line(b []byte) {
	r.Lines++
	var l logLine
	if json.Unmarshal(b, &l) != nil {
		r.Skipped++
		return
	}
	if l.Msg != "tls" && l.Msg != "handshake failed" {
		return
	}
	t, err := time.Parse(time.RFC3339Nano, l.Time)
	if (l.Side != "client" && l.Side != "backend") || (err != nil && !r.Since.IsZero()) {
		r.Skipped++
		return
	}
	if t.Before(r.Since) {
		return
	}
	r.Used++
	if !t.IsZero() {
		if r.From.IsZero() || t.Before(r.From) {
			r.From = t
		}
		if t.After(r.To) {
			r.To = t
		}
	}
	s := r.side(cmp.Or(clean(l.Listener), "default"), l.Side)
	if l.Msg == "handshake failed" {
		s.Failures[cmp.Or(clean(l.Reason), "other")]++
		return
	}
	group := cmp.Or(clean(l.Group), "unknown")
	s.Handshakes++
	s.Groups[group]++
	s.Versions[cmp.Or(clean(l.Version), "unknown")]++
	if l.PQ {
		s.PQ++
		return
	}
	key := l.Addr
	if host, _, err := net.SplitHostPort(key); err == nil && l.Side == "client" {
		key = host
	}
	p := s.peers[key]
	if p == nil {
		p = &peerReport{Peer: clean(key)}
		s.peers[key] = p
	}
	p.Handshakes++
	p.Groups = addNew(p.Groups, group)
	p.SNI = addNew(p.SNI, clean(l.SNI))
	p.ClientCerts = addNew(p.ClientCerts, clean(l.ClientCert))
	if t.After(p.LastSeen) {
		p.LastSeen = t
	}
}

func (r *report) side(listener, side string) *sideReport {
	l := r.byName[listener]
	if l == nil {
		l = &listenerReport{Name: listener}
		r.byName[listener] = l
	}
	s := &l.Client
	if side == "backend" {
		s = &l.Backend
	}
	if *s == nil {
		*s = &sideReport{Groups: map[string]int{}, Versions: map[string]int{}, Failures: map[string]int{}, peers: map[string]*peerReport{}}
	}
	return *s
}

func (r *report) finish(top int) {
	r.Listeners = slices.AppendSeq([]*listenerReport{}, maps.Values(r.byName))
	slices.SortFunc(r.Listeners, func(a, b *listenerReport) int { return strings.Compare(a.Name, b.Name) })
	for _, l := range r.Listeners {
		for _, s := range l.Sides() {
			if s.Handshakes > 0 {
				s.PQPercent = math.Round(1000*float64(s.PQ)/float64(s.Handshakes)) / 10
			}
			s.ClassicalPeerCount = len(s.peers)
			s.ClassicalPeers = slices.AppendSeq([]*peerReport{}, maps.Values(s.peers))
			slices.SortFunc(s.ClassicalPeers, func(a, b *peerReport) int {
				return cmp.Or(b.Handshakes-a.Handshakes, strings.Compare(a.Peer, b.Peer))
			})
			if top > 0 && len(s.ClassicalPeers) > top {
				s.ClassicalPeers = s.ClassicalPeers[:top]
			}
			for _, p := range s.ClassicalPeers {
				slices.Sort(p.Groups)
				slices.Sort(p.SNI)
				slices.Sort(p.ClientCerts)
			}
		}
		if l.Client != nil {
			l.ClassicalClients = l.Client.ClassicalPeerCount
		}
		if l.Backend != nil {
			l.ClassicalBackends = l.Backend.ClassicalPeerCount
		}
		l.Ready = l.ClassicalClients == 0 && l.ClassicalBackends == 0
	}
}

type namedSide struct {
	Name string
	*sideReport
}

func (l *listenerReport) Sides() []namedSide {
	var s []namedSide
	if l.Client != nil {
		s = append(s, namedSide{"client", l.Client})
	}
	if l.Backend != nil {
		s = append(s, namedSide{"backend", l.Backend})
	}
	return s
}

func (l *listenerReport) Verdict() string {
	if l.Ready {
		return `ready for -policy require: no classical handshakes in this period`
	}
	var who []string
	if l.ClassicalClients > 0 {
		who = append(who, plural(l.ClassicalClients, "client peer"))
	}
	if l.ClassicalBackends > 0 {
		who = append(who, plural(l.ClassicalBackends, "backend"))
	}
	return "NOT ready for -policy require: " + strings.Join(who, " and ") + " made classical handshakes, which require would refuse"
}

func plural(n int, s string) string {
	if n == 1 {
		return "1 " + s
	}
	return fmt.Sprintf("%d %ss", n, s)
}

// clean replaces control characters, so that log values cannot drive the terminal or break the text layout.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}

func addNew(s []string, v string) []string {
	if v == "" || slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

type count struct {
	Name string
	N    int
}

func byCount(m map[string]int) []count {
	c := make([]count, 0, len(m))
	for k, v := range m {
		c = append(c, count{k, v})
	}
	slices.SortFunc(c, func(a, b count) int { return cmp.Or(b.N-a.N, strings.Compare(a.Name, b.Name)) })
	return c
}

func ts(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}

func list(s []string) string { return cmp.Or(strings.Join(s, ", "), "-") }

func writeJSON(w io.Writer, r *report) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}

func writeText(w io.Writer, r *report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "pqgate post-quantum readiness report\n\n")
	fmt.Fprintf(tw, "period\t%s to %s\n", ts(r.From), ts(r.To))
	if !r.Since.IsZero() {
		fmt.Fprintf(tw, "since\t%s\n", ts(r.Since))
	}
	fmt.Fprintf(tw, "lines\t%d read, %d used, %d skipped\n", r.Lines, r.Used, r.Skipped)
	if len(r.Listeners) == 0 {
		fmt.Fprintln(tw, "\nno handshakes found: give pqgate's JSON log (its stderr)")
	}
	for _, l := range r.Listeners {
		fmt.Fprintf(tw, "\nlistener %s\n  %s\n", l.Name, l.Verdict())
		for _, s := range l.Sides() {
			fmt.Fprintf(tw, "\n  %s: %s, %d post-quantum (%.1f%%)\n", s.Name, plural(s.Handshakes, "handshake"), s.PQ, s.PQPercent)
			counts(tw, "groups", s.Groups)
			counts(tw, "versions", s.Versions)
			counts(tw, "failures", s.Failures)
			fmt.Fprintf(tw, "    classical peers: %d", s.ClassicalPeerCount)
			if len(s.ClassicalPeers) < s.ClassicalPeerCount {
				fmt.Fprintf(tw, ", top %d listed", len(s.ClassicalPeers))
			}
			fmt.Fprintln(tw)
			if len(s.ClassicalPeers) > 0 {
				fmt.Fprintln(tw, "      PEER\tHANDSHAKES\tLAST SEEN\tGROUPS\tSNI\tCLIENT CERT")
			}
			for _, p := range s.ClassicalPeers {
				fmt.Fprintf(tw, "      %s\t%d\t%s\t%s\t%s\t%s\n", p.Peer, p.Handshakes, ts(p.LastSeen), list(p.Groups), list(p.SNI), list(p.ClientCerts))
			}
		}
	}
	return tw.Flush()
}

func counts(w io.Writer, label string, m map[string]int) {
	if len(m) == 0 {
		fmt.Fprintf(w, "    %s\tnone\n", label)
	}
	for i, c := range byCount(m) {
		if i > 0 {
			label = ""
		}
		fmt.Fprintf(w, "    %s\t%s\t%d\n", label, c.Name, c.N)
	}
}

func writeHTML(w io.Writer, r *report) error { return reportHTML.Execute(w, r) }

var reportHTML = template.Must(template.New("report").Funcs(template.FuncMap{"ts": ts, "list": list, "byCount": byCount, "plural": plural}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>pqgate post-quantum readiness report</title>
<style>
body{font:15px/1.5 system-ui,sans-serif;color:#1b1b1b;max-width:72rem;margin:2rem auto;padding:0 1rem}
h1{font-size:1.6rem;margin-bottom:.5rem}
h2{font-size:1.25rem;margin-top:2.5rem;padding-bottom:.2rem;border-bottom:2px solid #ddd}
h3{font-size:1.05rem;margin:1.5rem 0 .3rem}
table{border-collapse:collapse;margin:.4rem 0 1rem}
th,td{text-align:left;padding:.25rem 1rem .25rem 0;vertical-align:top;border-bottom:1px solid #eee}
th{font-weight:600;border-bottom:1px solid #bbb}
.n{text-align:right;font-variant-numeric:tabular-nums}
.cols{display:flex;flex-wrap:wrap;align-items:flex-start;gap:0 3rem}
.yes,.no{display:inline-block;padding:.3rem .7rem;border-radius:4px;font-weight:600}
.yes{background:#e2f3e5;color:#14532d}.no{background:#fbe5e5;color:#7f1d1d}
code{font:13px ui-monospace,monospace}
</style>
</head>
<body>
<h1>pqgate post-quantum readiness report</h1>
<table>
<tr><th scope="row">Period</th><td>{{ts .From}} to {{ts .To}}</td></tr>
{{- if not .Since.IsZero}}
<tr><th scope="row">Since</th><td>{{ts .Since}}</td></tr>
{{- end}}
<tr><th scope="row">Generated</th><td>{{ts .Generated}}</td></tr>
<tr><th scope="row">Log lines</th><td>{{.Lines}} read, {{.Used}} used, {{.Skipped}} skipped</td></tr>
</table>
<p>Under <code>-policy prefer</code> pqgate offers post-quantum key exchange first and lets peers fall back to classical ECDHE.
Under <code>-policy require</code> it refuses every client and backend that cannot do post-quantum key exchange over TLS 1.3.
A listener is ready for <code>require</code> when no peer made a classical handshake in the period.</p>
<table>
<tr><th>Listener</th><th class="n">Client handshakes</th><th class="n">Post-quantum</th><th class="n">Classical clients</th><th class="n">Classical backends</th><th>Ready for require</th></tr>
{{- range .Listeners}}
<tr><td>{{.Name}}</td>{{with .Client}}<td class="n">{{.Handshakes}}</td><td class="n">{{printf "%.1f" .PQPercent}}%</td>{{else}}<td class="n">-</td><td class="n">-</td>{{end}}<td class="n">{{.ClassicalClients}}</td><td class="n">{{.ClassicalBackends}}</td><td>{{if .Ready}}yes{{else}}no{{end}}</td></tr>
{{- end}}
</table>
{{- range .Listeners}}
<h2>Listener {{.Name}}</h2>
<p class="{{if .Ready}}yes{{else}}no{{end}}">{{.Verdict}}</p>
{{- range .Sides}}
<h3>{{.Name}} side: {{plural .Handshakes "handshake"}}, {{.PQ}} post-quantum ({{printf "%.1f" .PQPercent}}%)</h3>
<div class="cols">
<table><tr><th>Key exchange group</th><th class="n">Handshakes</th></tr>
{{- range byCount .Groups}}<tr><td>{{.Name}}</td><td class="n">{{.N}}</td></tr>{{else}}<tr><td colspan="2">none</td></tr>{{end}}</table>
<table><tr><th>TLS version</th><th class="n">Handshakes</th></tr>
{{- range byCount .Versions}}<tr><td>{{.Name}}</td><td class="n">{{.N}}</td></tr>{{else}}<tr><td colspan="2">none</td></tr>{{end}}</table>
<table><tr><th>Failure reason</th><th class="n">Count</th></tr>
{{- range byCount .Failures}}<tr><td>{{.Name}}</td><td class="n">{{.N}}</td></tr>{{else}}<tr><td colspan="2">none</td></tr>{{end}}</table>
</div>
<p>Classical peers: {{.ClassicalPeerCount}}{{if lt (len .ClassicalPeers) .ClassicalPeerCount}}, the {{len .ClassicalPeers}} with most handshakes listed{{end}}</p>
{{- if .ClassicalPeers}}
<table><tr><th>Peer</th><th class="n">Handshakes</th><th>Last seen</th><th>Groups</th><th>SNI</th><th>Client certificate</th></tr>
{{- range .ClassicalPeers}}
<tr><td><code>{{.Peer}}</code></td><td class="n">{{.Handshakes}}</td><td>{{ts .LastSeen}}</td><td>{{list .Groups}}</td><td>{{list .SNI}}</td><td>{{list .ClientCerts}}</td></tr>
{{- end}}
</table>
{{- end}}
{{- end}}
{{- end}}
</body>
</html>
`))
