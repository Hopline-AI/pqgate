package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

const sampleLog = `{"time":"2026-12-04T10:00:00Z","level":"INFO","msg":"listening","version":"0.1.0"}
{"time":"2026-12-04T10:00:01Z","level":"INFO","msg":"tls","listener":"web","side":"client","addr":"10.0.0.1:1000","version":"TLS 1.3","group":"X25519MLKEM768","pq":true}
{"time":"2026-12-04T10:00:02Z","level":"INFO","msg":"tls","listener":"web","side":"client","addr":"10.0.0.1:1001","version":"TLS 1.3","group":"X25519MLKEM768","pq":true}
{"time":"2026-12-04T10:00:03Z","level":"INFO","msg":"tls","listener":"web","side":"client","addr":"10.0.0.2:2000","version":"TLS 1.2","group":"X25519","pq":false,"sni":"app.example"}
{"time":"2026-12-04T10:00:04Z","level":"INFO","msg":"tls","listener":"web","side":"client","addr":"10.0.0.2:2001","version":"TLS 1.3","group":"CurveP256","pq":false,"client_cert":"CN=teller"}
{"time":"2026-12-04T10:00:05Z","level":"INFO","msg":"tls","listener":"web","side":"client","addr":"[2001:db8::1]:3000","version":"TLS 1.2","group":"X25519","pq":false}
{"time":"2026-12-04T10:00:06Z","level":"WARN","msg":"handshake failed","listener":"web","side":"client","addr":"10.0.0.3:1","reason":"no_shared_group","err":"tls: no key exchanges supported by both client and server"}
{"time":"2026-12-04T10:00:07Z","level":"WARN","msg":"handshake failed","listener":"web","side":"client","addr":"10.0.0.3:2","reason":"timeout","err":"context deadline exceeded"}
{"time":"2026-12-04T10:00:08Z","level":"INFO","msg":"tls","listener":"web","side":"backend","addr":"db.internal:443","version":"TLS 1.3","group":"X25519","pq":false}
{"time":"2026-12-04T10:00:09Z","level":"INFO","msg":"tls","listener":"web","side":"backend","addr":"db.internal:8443","version":"TLS 1.3","group":"X25519","pq":false}
{"time":"2026-12-04T10:00:10Z","level":"INFO","msg":"tls","listener":"api","side":"client","addr":"10.0.0.9:5","version":"TLS 1.3","group":"X25519MLKEM768","pq":true}
{"time":"2026-12-04T10:00:11Z","level":"WARN","msg":"handshake failed","listener":"api","side":"client","addr":"10.0.0.8:5","reason":"protocol_version"}

pqgate: listen tcp :443: bind: address already in use
{"time":"2026-12-04T10:00:12Z","msg":"tls","side":"
{"time":"2026-12-04T10:00:13Z","msg":"tls","listener":"web","side":"sideways","addr":"10.0.0.7:1"}
`

func reportRun(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := runReport(args, strings.NewReader(stdin), &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	return out.String()
}

func runJSON(t *testing.T, stdin string, args ...string) *report {
	t.Helper()
	var r report
	if err := json.Unmarshal([]byte(reportRun(t, stdin, append([]string{"-format", "json"}, args...)...)), &r); err != nil {
		t.Fatal(err)
	}
	r.Generated = time.Time{}
	return &r
}

func at(s string) time.Time { t, _ := time.Parse(time.RFC3339Nano, s); return t }

func classical(at time.Time, addr string) string {
	return fmt.Sprintf(`{"time":%q,"msg":"tls","listener":"web","side":"client","addr":%q,"version":"TLS 1.2","group":"X25519","pq":false}`+"\n",
		at.Format(time.RFC3339Nano), addr)
}

func TestReportAggregates(t *testing.T) {
	r := runJSON(t, sampleLog)
	if len(r.Listeners) != 2 {
		t.Fatalf("listeners: %+v", r.Listeners)
	}
	api, web := r.Listeners[0], r.Listeners[1]
	for _, c := range []struct {
		name      string
		got, want any
	}{
		{"lines read, used, skipped", []int{r.Lines, r.Used, r.Skipped}, []int{15, 11, 3}},
		{"period", []time.Time{r.From, r.To}, []time.Time{at("2026-12-04T10:00:01Z"), at("2026-12-04T10:00:11Z")}},
		{"names", []string{api.Name, web.Name}, []string{"api", "web"}},
		{"web client pq", []any{web.Client.Handshakes, web.Client.PQ, web.Client.PQPercent}, []any{5, 2, 40.0}},
		{"web client groups", web.Client.Groups, map[string]int{"X25519MLKEM768": 2, "X25519": 2, "CurveP256": 1}},
		{"web client versions", web.Client.Versions, map[string]int{"TLS 1.3": 3, "TLS 1.2": 2}},
		{"web client failures", web.Client.Failures, map[string]int{"no_shared_group": 1, "timeout": 1}},
		{"web client peers", web.Client.ClassicalPeers, []*peerReport{
			{Peer: "10.0.0.2", Handshakes: 2, Groups: []string{"CurveP256", "X25519"}, SNI: []string{"app.example"},
				ClientCerts: []string{"CN=teller"}, LastSeen: at("2026-12-04T10:00:04Z")},
			{Peer: "2001:db8::1", Handshakes: 1, Groups: []string{"X25519"}, LastSeen: at("2026-12-04T10:00:05Z")},
		}},
		{"web backend", []any{web.Backend.Handshakes, web.Backend.PQPercent, web.Backend.ClassicalPeers[0].Peer, web.Backend.ClassicalPeers[1].Peer},
			[]any{2, 0.0, "db.internal:443", "db.internal:8443"}},
		{"web readiness", []any{web.Ready, web.ClassicalClients, web.ClassicalBackends}, []any{false, 2, 2}},
		{"api readiness", []any{api.Ready, api.ClassicalClients, api.Backend == nil, api.Client.PQPercent}, []any{true, 0, true, 100.0}},
		{"api failures", api.Client.Failures, map[string]int{"protocol_version": 1}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			got, _ := json.Marshal(c.got)
			want, _ := json.Marshal(c.want)
			t.Errorf("%s = %s, want %s", c.name, got, want)
		}
	}
}

func TestReportSince(t *testing.T) {
	now := time.Now()
	in := classical(now.Add(-2*time.Hour), "10.0.0.1:1") + classical(now.Add(-10*time.Minute), "10.0.0.2:1") +
		`{"time":"yesterday","msg":"tls","listener":"web","side":"client","addr":"10.0.0.3:1","group":"X25519","pq":false}` + "\n"
	for _, c := range []struct {
		args                []string
		handshakes, skipped int
	}{
		{nil, 3, 0},
		{[]string{"-since", "1h"}, 1, 1},
		{[]string{"-since", now.Add(-3 * time.Hour).Format(time.RFC3339)}, 2, 1},
	} {
		r := runJSON(t, in, c.args...)
		if got := r.Listeners[0].Client.Handshakes; got != c.handshakes || r.Skipped != c.skipped {
			t.Errorf("%v: %d handshakes, %d skipped; want %d, %d", c.args, got, r.Skipped, c.handshakes, c.skipped)
		}
	}
}

func TestReportTop(t *testing.T) {
	var in strings.Builder
	base := at("2026-12-04T10:00:00Z")
	for i := range 5 {
		for j := range i + 1 {
			in.WriteString(classical(base.Add(time.Duration(j)*time.Second), fmt.Sprintf("10.0.0.%d:%d", i, 1000+j)))
		}
	}
	for _, c := range []struct {
		top  string
		want []string
	}{
		{"2", []string{"10.0.0.4", "10.0.0.3"}},
		{"0", []string{"10.0.0.4", "10.0.0.3", "10.0.0.2", "10.0.0.1", "10.0.0.0"}},
	} {
		s := runJSON(t, in.String(), "-top", c.top).Listeners[0].Client
		var got []string
		for _, p := range s.ClassicalPeers {
			got = append(got, p.Peer)
		}
		if !reflect.DeepEqual(got, c.want) || s.ClassicalPeerCount != 5 || s.ClassicalPeers[0].Handshakes != 5 {
			t.Errorf("-top %s: %v of %d", c.top, got, s.ClassicalPeerCount)
		}
	}
}

func TestReportFiles(t *testing.T) {
	lines := strings.SplitAfter(sampleLog, "\n")
	first, second := strings.Join(lines[:7], ""), strings.Join(lines[7:], "")
	dir := t.TempDir()
	a, b := filepath.Join(dir, "pqgate.log.1"), filepath.Join(dir, "pqgate.log")
	os.WriteFile(a, []byte(first), 0o600)
	os.WriteFile(b, []byte(second), 0o600)

	want := runJSON(t, sampleLog)
	for _, args := range [][]string{{a, b}, {b, a}, {a, "-"}} {
		if got := runJSON(t, second, args...); !reflect.DeepEqual(got, want) {
			t.Errorf("%v: got %+v, want %+v", args, got, want)
		}
	}
}

func TestReportText(t *testing.T) {
	out := reportRun(t, sampleLog+`{"time":"2026-12-04T10:00:20Z","msg":"tls","listener":"web","side":"client","addr":"10.0.0.6:9","group":"X25519","pq":false,"sni":"\u001b[2Jevil"}`+"\n")
	for _, want := range []string{
		"lines   16 read, 12 used, 3 skipped",
		"listener api\n  ready for -policy require: no classical handshakes in this period",
		"listener web\n  NOT ready for -policy require: 3 client peers and 2 backends made classical handshakes, which require would refuse",
		"client: 6 handshakes, 2 post-quantum (33.3%)",
		"10.0.0.2     2           2026-12-04T10:00:04Z  CurveP256, X25519  app.example  CN=teller",
		"?[2Jevil",
		"db.internal:8443",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("control character reached the terminal output")
	}
}

func TestReportHTML(t *testing.T) {
	out := reportRun(t, sampleLog+`{"time":"2026-12-04T10:00:20Z","msg":"tls","listener":"web","side":"client","addr":"10.0.0.6:9","group":"X25519","pq":false,"sni":"<script>alert(1)</script>","client_cert":"CN=\"><img src=x>"}`+"\n", "-format", "html")
	for _, want := range []string{
		"<title>pqgate post-quantum readiness report</title>",
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		"CN=&#34;&gt;&lt;img src=x&gt;",
		"NOT ready for -policy require",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<script>") || strings.Contains(out, "<img") {
		t.Errorf("unescaped value in:\n%s", out)
	}
}

func TestReportErrors(t *testing.T) {
	for _, c := range []struct {
		args  []string
		stdin string
		code  int
	}{
		{[]string{"-format", "pdf"}, "", 2},
		{[]string{"-since", "last tuesday"}, "", 2},
		{[]string{"-bogus"}, "", 2},
		{[]string{filepath.Join(t.TempDir(), "missing.log")}, "", 1},
		{nil, strings.Repeat("x", 2<<20), 1},
		{[]string{"-h"}, "", 0},
	} {
		var out, errb bytes.Buffer
		if code := runReport(c.args, strings.NewReader(c.stdin), &out, &errb); code != c.code {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.code, errb.String())
		}
	}
}

func TestReportLarge(t *testing.T) {
	var in strings.Builder
	base := at("2026-12-04T00:00:00Z")
	const n = 200_000
	for i := range n {
		group, pq, peer := "X25519MLKEM768", true, i%5000
		if i%10 == 0 {
			group, pq, peer = "X25519", false, (i/10)%1000
		}
		fmt.Fprintf(&in, `{"time":%q,"level":"INFO","msg":"tls","listener":"web","side":"client","addr":"10.0.%d.%d:%d","version":"TLS 1.3","group":%q,"pq":%t,"cipher":"TLS_AES_128_GCM_SHA256"}`+"\n",
			base.Add(time.Duration(i)*time.Millisecond).Format(time.RFC3339Nano), peer/256, peer%256, 1024+i%60000, group, pq)
	}
	limit := 2 * time.Second
	if bi, ok := debug.ReadBuildInfo(); ok && slices.Contains(bi.Settings, debug.BuildSetting{Key: "-race", Value: "true"}) {
		limit = time.Minute // the race detector slows JSON decoding about 30x
	}
	start := time.Now()
	r := runJSON(t, in.String(), "-top", "5")
	if d := time.Since(start); d > limit {
		t.Errorf("took %v, want under %v", d, limit)
	}
	s := r.Listeners[0].Client
	if r.Lines != n || s.Handshakes != n || s.PQ != n*9/10 || s.ClassicalPeerCount != 1000 || len(s.ClassicalPeers) != 5 || s.ClassicalPeers[0].Handshakes != 20 {
		t.Errorf("lines %d, handshakes %d, pq %d, classical peers %d (%d listed)", r.Lines, s.Handshakes, s.PQ, s.ClassicalPeerCount, len(s.ClassicalPeers))
	}
}

func TestReportEmpty(t *testing.T) {
	if out := reportRun(t, "", "-format", "json"); !strings.Contains(out, `"listeners": []`) {
		t.Errorf("json: %s", out)
	}
	if out := reportRun(t, "not a pqgate log\n"); !strings.Contains(out, "no handshakes found") {
		t.Errorf("text: %s", out)
	}
}
