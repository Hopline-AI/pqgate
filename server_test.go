package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

const oneListener = `
listeners:
  - name: web
    listen: 127.0.0.1:0
    policy: %s
    tls:
      certificates: [{cert: %s, key: %s}]
    routes:
      - to: [%s]
`

func TestInboundHTTP(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "app.example")
	h := start(t, oneListener, "prefer", cert, key, named(t, "app").URL)

	req, _ := http.NewRequest("GET", "https://"+h.addr("web")+"/x", nil)
	req.Host = "app.example"
	resp, err := httpsClient(p.client("app.example")).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if want := "app host=app.example xff=127.0.0.1 subject= body="; string(body) != want {
		t.Errorf("backend saw %q, want %q", body, want)
	}
	if resp.ProtoMajor != 2 || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("client got %s with %s, want HTTP/2 with X25519MLKEM768", resp.Proto, resp.TLS.CurveID)
	}
	h.logs.waitLog(t, `"listener":"web"`, `"side":"client"`, `"group":"X25519MLKEM768"`, `"pq":true`, `"sni":"app.example"`)
}

func TestPolicies(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	echo := echoServer(t)
	h := start(t, `
listeners:
  - {name: prefer, listen: 127.0.0.1:0, policy: prefer, tls: {certificates: [{cert: %[1]s, key: %[2]s}]}, routes: [{to: [tcp://%[3]s]}]}
  - {name: require, listen: 127.0.0.1:0, policy: require, tls: {certificates: [{cert: %[1]s, key: %[2]s}]}, routes: [{to: [tcp://%[3]s]}]}
`, cert, key, echo)
	tls12 := &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	rsaKex := &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	cbc := &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}}
	only := func(id tls.CurveID) *tls.Config { return &tls.Config{CurvePreferences: []tls.CurveID{id}} }
	for _, c := range []struct {
		name, policy string
		client       *tls.Config
		want         tls.CurveID // 0: handshake must fail
	}{
		{"default client, prefer", "prefer", &tls.Config{}, tls.X25519MLKEM768},
		{"default client, require", "require", &tls.Config{}, tls.X25519MLKEM768},
		{"X25519 only, prefer", "prefer", only(tls.X25519), tls.X25519},
		{"X25519 only, require", "require", only(tls.X25519), 0},
		{"TLS 1.2, prefer", "prefer", tls12, tls.CurveP256},
		{"TLS 1.2, require", "require", tls12, 0},
		{"RSA key transport", "prefer", rsaKex, 0},
		{"CBC suite", "prefer", cbc, 0},
		{"MLKEM1024 only", "require", only(tls.MLKEM1024), tls.MLKEM1024},
		{"SecP384r1MLKEM1024 only", "require", only(tls.SecP384r1MLKEM1024), tls.SecP384r1MLKEM1024},
		{"SecP256r1MLKEM768 only", "require", only(tls.SecP256r1MLKEM768), tls.SecP256r1MLKEM768},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.client.RootCAs, c.client.ServerName = p.pool, "gate.test"
			conn, err := tls.Dial("tcp", h.addr(c.policy), c.client)
			if c.want == 0 {
				if err == nil {
					conn.Close()
					t.Fatalf("handshake succeeded with %s, want failure", conn.ConnectionState().CurveID)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if got := conn.ConnectionState().CurveID; got != c.want {
				t.Errorf("negotiated %s, want %s", got, c.want)
			}
		})
	}
	h.logs.waitLog(t, `"listener":"require"`, `"reason":"no_shared_group"`)
	h.logs.waitLog(t, `"listener":"require"`, `"reason":"protocol_version"`)
	if m := h.metrics(); !strings.Contains(m, `pqgate_handshake_failures_total{listener="require",side="client",reason="no_shared_group"} 1`+"\n") {
		t.Errorf("failure metric missing:\n%s", m)
	}
}

func TestInboundTCP(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	h := start(t, oneListener, "require", cert, key, "tcp://"+echoServer(t))
	conn, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	data := make([]byte, 4<<20)
	rand.Read(data)
	go func() { conn.Write(data); conn.CloseWrite() }()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("echoed %d bytes (err %v), want the %d sent", len(got), err, len(data))
	}
}

func upstream(t *testing.T, p *pki, cfg *tls.Config) *httptest.Server {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s group=%s", r.Host, r.TLS.CurveID)
	}))
	cfg.Certificates = []tls.Certificate{p.pair("upstream", "partner.test")}
	s.TLS = cfg
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestOutboundHTTPS(t *testing.T) {
	p := newPKI(t)
	pq := upstream(t, p, &tls.Config{})
	classical := upstream(t, p, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	h := start(t, `
listeners:
  - {name: pq, listen: 127.0.0.1:0, policy: require, routes: [{to: [%[1]s], backend_tls: {ca: %[3]s, name: partner.test}}]}
  - {name: strict, listen: 127.0.0.1:0, policy: require, routes: [{to: [%[2]s], backend_tls: {ca: %[3]s, name: partner.test}}]}
  - {name: lenient, listen: 127.0.0.1:0, policy: prefer, routes: [{to: [%[2]s], backend_tls: {ca: %[3]s, name: partner.test}}]}
`, pq.URL, classical.URL, p.ca)

	host := strings.TrimPrefix(pq.URL, "https://")
	if code, body := get(t, http.DefaultClient, "http://"+h.addr("pq")+"/"); code != 200 || body != "host="+host+" group=X25519MLKEM768" {
		t.Errorf("got %d %q", code, body)
	}
	h.logs.waitLog(t, `"listener":"pq"`, `"side":"backend"`, `"group":"X25519MLKEM768"`, `"pq":true`)
	if code, _ := get(t, http.DefaultClient, "http://"+h.addr("strict")+"/"); code != http.StatusBadGateway {
		t.Errorf("classical upstream under require: got %d, want 502", code)
	}
	h.logs.waitLog(t, `"listener":"strict"`, `"handshake failed"`, `"side":"backend"`, `"reason":"peer_rejected"`)
	if code, _ := get(t, http.DefaultClient, "http://"+h.addr("lenient")+"/"); code != 200 {
		t.Errorf("classical upstream under prefer: got %d, want 200", code)
	}
	h.logs.waitLog(t, `"listener":"lenient"`, `"side":"backend"`, `"group":"X25519"`, `"pq":false`)
}

func TestMutualTLS(t *testing.T) {
	p := newPKI(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{p.pair("partner", "partner.test")},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: p.pool})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		tc := c.(*tls.Conn)
		tc.Handshake()
		fmt.Fprintf(c, "hello %s", tc.ConnectionState().PeerCertificates[0].Subject.CommonName)
		c.Close()
	}()
	bankCert, bankKey := p.issue("bank", "bank.test")
	cert, key := p.issue("gate", "gate.test")
	h := start(t, `
listeners:
  - {name: out, listen: 127.0.0.1:0, routes: [{to: [tls://%[1]s], backend_tls: {ca: %[2]s, name: partner.test, cert: %[3]s, key: %[4]s}}]}
  - {name: in, listen: 127.0.0.1:0, tls: {certificates: [{cert: %[5]s, key: %[6]s}], client_ca: %[2]s}, routes: [{to: [tcp://%[7]s]}]}
`, ln.Addr(), p.ca, bankCert, bankKey, cert, key, echoServer(t))

	c, err := net.Dial("tcp", h.addr("out"))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(c)
	c.Close()
	if string(got) != "hello bank.test" {
		t.Errorf("partner said %q", got)
	}

	try := func(certs ...tls.Certificate) error {
		c, err := tls.Dial("tcp", h.addr("in"), p.client("gate.test", certs...))
		if err != nil {
			return err
		}
		defer c.Close()
		c.Write([]byte("ping"))
		_, err = io.ReadFull(c, make([]byte, 4))
		return err
	}
	if err := try(); err == nil {
		t.Error("connected without a client certificate")
	}
	if err := try(p.pair("teller", "teller.test")); err != nil {
		t.Errorf("with a client certificate: %v", err)
	}
	h.logs.waitLog(t, `"client_cert":"CN=teller.test"`)
	h.logs.waitLog(t, `"reason":"client_cert_missing"`)
}

func TestCertReload(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "old.test")
	h := start(t, oneListener, "prefer", cert, key, "tcp://"+echoServer(t))
	served := func() string {
		c, err := tls.Dial("tcp", h.addr("web"), p.client("127.0.0.1"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	if got := served(); got != "old.test" {
		t.Fatalf("served %s", got)
	}
	newCert, newKey := p.issue("next", "new.test")
	for src, dst := range map[string]string{newCert: cert, newKey: key} {
		b, _ := os.ReadFile(src)
		os.WriteFile(dst, b, 0o600)
	}
	later := time.Now().Add(time.Minute)
	os.Chtimes(cert, later, later)
	os.Chtimes(key, later, later)
	if got := served(); got != "new.test" {
		t.Fatalf("after renewal served %s, want new.test", got)
	}
	os.WriteFile(cert, []byte("garbage"), 0o600)
	later = later.Add(time.Minute)
	os.Chtimes(cert, later, later)
	for range 3 {
		if got := served(); got != "new.test" {
			t.Fatalf("after a broken write served %s, want the last good certificate", got)
		}
	}
	h.logs.waitLog(t, "reload failed, keeping the last good copy")
	if n := strings.Count(h.logs.String(), "reload failed"); n != 1 {
		t.Errorf("logged the broken file %d times, want once", n)
	}
}

func TestPortCheckIsQuiet(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	h := start(t, oneListener, "prefer", cert, key, "tcp://"+echoServer(t))
	c, err := net.Dial("tcp", h.addr("web"))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	c2, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test"))
	if err != nil {
		t.Fatal(err)
	}
	c2.Close()
	h.logs.waitLog(t, `"msg":"tls"`)
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(h.logs.String(), "handshake failed") {
		t.Errorf("a bare TCP connect was logged as a failed handshake:\n%s", h.logs)
	}
}

func TestSNIRouting(t *testing.T) {
	p := newPKI(t)
	aCert, aKey := p.issue("a", "a.test")
	bCert, bKey := p.issue("b", "*.b.test")
	h := start(t, `
listeners:
  - name: web
    listen: 127.0.0.1:0
    tls:
      certificates: [{cert: %s, key: %s}, {cert: %s, key: %s}]
    routes:
      - {sni: [a.test], to: [%s]}
      - {sni: ["*.b.test"], to: [%s]}
`, aCert, aKey, bCert, bKey, named(t, "A").URL, named(t, "B").URL)
	for _, c := range []struct{ sni, cn, backend string }{{"a.test", "a.test", "A"}, {"x.b.test", "*.b.test", "B"}, {"Y.B.TEST", "*.b.test", "B"}} {
		resp, err := httpsClient(p.client(c.sni)).Get("https://" + h.addr("web") + "/")
		if err != nil {
			t.Fatalf("%s: %v", c.sni, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if cn := resp.TLS.PeerCertificates[0].Subject.CommonName; cn != c.cn || !strings.HasPrefix(string(body), c.backend+" ") {
			t.Errorf("%s: certificate %s, backend %q; want %s and %s", c.sni, cn, body, c.cn, c.backend)
		}
	}
	cfg := p.client("other.test")
	cfg.InsecureSkipVerify = true
	if conn, err := tls.Dial("tcp", h.addr("web"), cfg); err == nil {
		if _, err := conn.Read(make([]byte, 1)); err == nil {
			t.Error("a name with no route was served")
		}
		conn.Close()
	}
	h.logs.waitLog(t, `"connection rejected"`, `"reason":"no_route"`)
}

func TestLoadBalancing(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	a, b, c := named(t, "A"), named(t, "B"), named(t, "C")
	h := start(t, oneListener, "prefer", cert, key, strings.Join([]string{a.URL, b.URL, c.URL}, ", "))
	client := httpsClient(p.client("gate.test"))
	count := func(n int) map[string]int {
		seen := map[string]int{}
		for range n {
			resp, err := client.Post("https://"+h.addr("web")+"/", "text/plain", strings.NewReader("payload"))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.HasSuffix(string(body), "body=payload") {
				t.Fatalf("got %d %q", resp.StatusCode, body)
			}
			seen[string(body[:1])]++
		}
		return seen
	}
	if seen := count(30); seen["A"] != 10 || seen["B"] != 10 || seen["C"] != 10 {
		t.Errorf("round robin gave %v", seen)
	}
	b.Close()
	if seen := count(30); seen["B"] != 0 || seen["A"]+seen["C"] != 30 {
		t.Errorf("with B down got %v", seen)
	}
	m := h.metrics()
	for _, want := range []string{
		`pqgate_backend_up{listener="web",backend="` + b.URL + `"} 0` + "\n",
		`pqgate_backend_up{listener="web",backend="` + a.URL + `"} 1` + "\n",
		`pqgate_backend_errors_total{listener="web",backend="` + b.URL + `",stage="connect"} 1` + "\n",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

func TestTCPFailover(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	dead.Close()
	h := start(t, oneListener, "prefer", cert, key, "tcp://"+dead.Addr().String()+", tcp://"+echoServer(t))
	for range 3 {
		conn, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test"))
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("hi"))
		buf := make([]byte, 2)
		if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
			t.Fatalf("echo through failover: %q %v", buf, err)
		}
		conn.Close()
	}
}

func TestReload(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	a, b := named(t, "A"), named(t, "B")
	h := start(t, oneListener, "prefer", cert, key, a.URL)
	client := httpsClient(p.client("gate.test"))
	first := h.addr("web")
	backend := func(addr string) string {
		_, body := get(t, client, "https://"+addr+"/")
		return body[:1]
	}
	if got := backend(first); got != "A" {
		t.Fatalf("before reload: %s", got)
	}

	h.write(oneListener, "prefer", cert, key, b.URL)
	if err := h.s.reload(); err != nil {
		t.Fatal(err)
	}
	if h.addr("web") != first {
		t.Error("reload rebound the port")
	}
	if got := backend(first); got != "B" {
		t.Errorf("after reload: %s", got)
	}

	h.write("listeners: [{name: web, listen: 127.0.0.1:0, routes: []}]")
	if err := h.s.reload(); err == nil {
		t.Error("an invalid file was accepted")
	}
	if got := backend(first); got != "B" {
		t.Errorf("after a failed reload: %s", got)
	}
	h.logs.waitLog(t, "reload failed, keeping the running configuration")

	h.write(oneListener+`
  - {name: extra, listen: 127.0.0.1:0, tls: {certificates: [{cert: %[2]s, key: %[3]s}]}, routes: [{to: [%[5]s]}]}
`, "prefer", cert, key, b.URL, a.URL)
	if err := h.s.reload(); err != nil {
		t.Fatal(err)
	}
	if got := backend(h.addr("extra")); got != "A" {
		t.Errorf("new listener: %s", got)
	}
	extra := h.addr("extra")
	h.write(oneListener, "prefer", cert, key, b.URL)
	if err := h.s.reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := net.DialTimeout("tcp", extra, time.Second); err == nil {
		t.Error("a removed listener still accepts connections")
	}
	m := h.metrics()
	if !strings.Contains(m, `pqgate_config_reloads_total{result="success"} 3`+"\n") || !strings.Contains(m, `pqgate_config_reloads_total{result="failure"} 1`+"\n") {
		t.Errorf("reload metrics:\n%s", m)
	}
}

func TestMaxConnections(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	h := start(t, `
listeners:
  - {name: web, listen: 127.0.0.1:0, max_connections: 2, tls: {certificates: [{cert: %s, key: %s}]}, routes: [{to: [tcp://%s]}]}
`, cert, key, echoServer(t))
	var open []*tls.Conn
	for range 2 {
		c, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test"))
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	if c, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test")); err == nil {
		c.Close()
		t.Error("a third connection was accepted over the limit of 2")
	}
	open[0].Close()
	time.Sleep(50 * time.Millisecond)
	c, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test"))
	if err != nil {
		t.Fatalf("after one closed: %v", err)
	}
	c.Close()
	open[1].Close()
	if m := h.metrics(); !strings.Contains(m, `pqgate_connections_rejected_total{listener="web",reason="limit"} 1`+"\n") {
		t.Errorf("rejection metric missing:\n%s", m)
	}
}

func TestIdleTimeout(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	h := start(t, `
listeners:
  - {name: web, listen: 127.0.0.1:0, idle_timeout: 300ms, tls: {certificates: [{cert: %s, key: %s}]}, routes: [{to: [tcp://%s]}]}
`, cert, key, echoServer(t))
	busy, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test"))
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	for range 10 {
		busy.Write([]byte("x"))
		busy.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(busy, make([]byte, 1)); err != nil {
			t.Fatalf("an active connection was closed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	idle, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test"))
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	idle.Write([]byte("x"))
	io.ReadFull(idle, make([]byte, 1))
	idle.SetReadDeadline(time.Now().Add(2 * time.Second))
	start := time.Now()
	if _, err := idle.Read(make([]byte, 1)); err == nil || time.Since(start) > time.Second {
		t.Errorf("idle connection: err %v after %s, want it closed after about 300ms", err, time.Since(start))
	}
}

func TestForwardClientCert(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	backend := named(t, "app")
	h := start(t, `
listeners:
  - name: web
    listen: 127.0.0.1:0
    tls: {certificates: [{cert: %[1]s, key: %[2]s}], client_ca: %[3]s}
    routes: [{to: [%[4]s], forward_client_cert: true}]
  - name: plain
    listen: 127.0.0.1:0
    tls: {certificates: [{cert: %[1]s, key: %[2]s}]}
    routes: [{to: [%[5]s]}]
`, cert, key, p.ca, backend.URL, httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "subject=%q client-cert=%q", r.Header.Get("X-Client-Cert-Subject"), r.Header.Get("Client-Cert"))
	})).URL)

	teller := p.pair("teller", "teller.test")
	_, body := get(t, httpsClient(p.client("gate.test", teller)), "https://"+h.addr("web")+"/")
	if !strings.Contains(body, "subject=CN=teller.test") {
		t.Errorf("backend saw %q", body)
	}
	req, _ := http.NewRequest("GET", "https://"+h.addr("web")+"/", nil)
	req.Header.Set("X-Client-Cert-Subject", "CN=forged")
	resp, err := httpsClient(p.client("gate.test", teller)).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(b), "forged") {
		t.Errorf("a forged header reached the backend: %q", b)
	}

	req, _ = http.NewRequest("GET", "https://"+h.addr("plain")+"/", nil)
	req.Header.Set("X-Client-Cert-Subject", "CN=forged")
	req.Header.Set("Client-Cert", ":Zm9yZ2Vk:")
	resp, err = httpsClient(p.client("gate.test")).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != `subject="" client-cert=""` {
		t.Errorf("client certificate headers were not stripped: %q", b)
	}
}

func TestForwardedCertParses(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	var got string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("Client-Cert") }))
	defer backend.Close()
	h := start(t, `
listeners:
  - {name: web, listen: 127.0.0.1:0, tls: {certificates: [{cert: %s, key: %s}], client_ca: %s}, routes: [{to: [%s], forward_client_cert: true}]}
`, cert, key, p.ca, backend.URL)
	teller := p.pair("teller", "teller.test")
	get(t, httpsClient(p.client("gate.test", teller)), "https://"+h.addr("web")+"/")
	der, err := base64.StdEncoding.DecodeString(strings.Trim(got, ":"))
	if err != nil {
		t.Fatalf("Client-Cert %q: %v", got, err)
	}
	if c, err := x509.ParseCertificate(der); err != nil || !c.Equal(teller.Leaf) {
		t.Errorf("Client-Cert does not carry the client's certificate: %v", err)
	}
}

func TestCRL(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	alice, bob := p.pair("alice", "alice"), p.pair("bob", "bob")
	crl := p.crl("clients.crl", alice)
	h := start(t, `
listeners:
  - {name: web, listen: 127.0.0.1:0, tls: {certificates: [{cert: %s, key: %s}], client_ca: %s, client_crl: %s}, routes: [{to: [tcp://%s]}]}
`, cert, key, p.ca, crl, echoServer(t))
	try := func(c tls.Certificate) error {
		conn, err := tls.Dial("tcp", h.addr("web"), p.client("gate.test", c))
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.Write([]byte("x"))
		_, err = io.ReadFull(conn, make([]byte, 1))
		return err
	}
	if err := try(alice); err == nil {
		t.Error("a revoked certificate was accepted")
	}
	if err := try(bob); err != nil {
		t.Errorf("a valid certificate was refused: %v", err)
	}
	h.logs.waitLog(t, `"reason":"bad_certificate"`, "revoked")

	os.Rename(p.crl("next.crl", alice, bob), crl)
	later := time.Now().Add(time.Minute)
	os.Chtimes(crl, later, later)
	if err := try(bob); err == nil {
		t.Error("bob was accepted after the CRL revoked him")
	}
	if m := h.metrics(); !strings.Contains(m, `pqgate_client_crl_next_update_timestamp_seconds{listener="web"}`) {
		t.Error("CRL metric missing")
	}
}

var metricLine = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? (-?[0-9.e+-]+|\+Inf|NaN)$`)

func TestAdmin(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	h := start(t, `
admin: {listen: 127.0.0.1:0}
log: {access: true}
listeners:
  - {name: web, listen: 127.0.0.1:0, tls: {certificates: [{cert: %[1]s, key: %[2]s}]}, routes: [{to: [%[3]s]}]}
  - {name: raw, listen: 127.0.0.1:0, tls: {certificates: [{cert: %[1]s, key: %[2]s}]}, routes: [{to: ["tcp://%[4]s"]}]}
`, cert, key, named(t, "app").URL, echoServer(t))
	get(t, httpsClient(p.client("gate.test")), "https://"+h.addr("web")+"/hello?secret=1")
	c, err := tls.Dial("tcp", h.addr("raw"), p.client("gate.test"))
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("abc"))
	io.ReadFull(c, make([]byte, 3))
	c.Close()
	h.logs.waitLog(t, `"msg":"request"`, `"path":"/hello"`, `"status":200`)
	h.logs.waitLog(t, `"msg":"connection"`, `"bytes_in":3`, `"bytes_out":3`)
	if strings.Contains(h.logs.String(), "secret") {
		t.Error("the access log recorded a query string")
	}

	admin := "http://" + h.s.adminAddr
	for path, want := range map[string]string{"/healthz": "ok\n", "/readyz": "ready\n"} {
		if code, body := get(t, http.DefaultClient, admin+path); code != 200 || body != want {
			t.Errorf("%s: %d %q", path, code, body)
		}
	}
	code, m := get(t, http.DefaultClient, admin+"/metrics")
	if code != 200 {
		t.Fatalf("/metrics: %d", code)
	}
	for _, want := range []string{
		`pqgate_build_info{version="` + version + `"`,
		`pqgate_handshakes_total{listener="web",side="client",group="X25519MLKEM768",version="TLS 1.3",pq="true"} 1` + "\n",
		`pqgate_http_requests_total{listener="web",code="200"} 1` + "\n",
		`pqgate_http_request_duration_seconds_bucket{listener="web",le="+Inf"} 1` + "\n",
		`pqgate_connections_total{listener="raw"} 1` + "\n",
		`pqgate_certificate_expiry_timestamp_seconds{listener="web",file="` + strings.ReplaceAll(cert, `\`, `\\`) + `"}`,
		`pqgate_received_bytes_total{listener="raw"}`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	for line := range strings.SplitSeq(strings.TrimSpace(m), "\n") {
		if !strings.HasPrefix(line, "# ") && !metricLine.MatchString(line) {
			t.Errorf("not Prometheus text format: %q", line)
		}
	}
	if resp, err := http.Post(admin+"/reload", "", nil); err != nil || resp.StatusCode != 200 {
		t.Errorf("POST /reload: %v %v", resp.Status, err)
	}
	if code, _ := get(t, http.DefaultClient, admin+"/reload"); code != http.StatusMethodNotAllowed {
		t.Errorf("GET /reload: %d", code)
	}
}

func TestShutdownDrains(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	h := start(t, oneListener, "prefer", cert, key, "tcp://"+echoServer(t))
	addr := h.addr("web")
	conn, err := tls.Dial("tcp", addr, p.client("gate.test"))
	if err != nil {
		t.Fatal(err)
	}
	h.cancel()
	time.Sleep(50 * time.Millisecond)
	if _, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		t.Error("still accepting after shutdown began")
	}
	conn.Write([]byte("still here"))
	buf := make([]byte, 10)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "still here" {
		t.Errorf("open connection during drain: %q %v", buf, err)
	}
	conn.Close()
	select {
	case err := <-h.done:
		h.done <- err
	case <-time.After(5 * time.Second):
		t.Fatal("run did not return after the last connection closed")
	}
}

func TestProxyProtocol(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	seen := make(chan string, 1)
	backend, _ := net.Listen("tcp", "127.0.0.1:0")
	defer backend.Close()
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		pc, err := readProxyHeader(c)
		if err != nil {
			seen <- err.Error()
			return
		}
		seen <- pc.RemoteAddr().String()
		io.Copy(pc, pc)
		pc.Close()
	}()
	h := start(t, `
listeners:
  - {name: web, listen: 127.0.0.1:0, proxy_protocol: true, tls: {certificates: [{cert: %[1]s, key: %[2]s}]}, routes: [{to: [%[3]s]}]}
  - {name: raw, listen: 127.0.0.1:0, proxy_protocol: true, tls: {certificates: [{cert: %[1]s, key: %[2]s}]}, routes: [{to: ["tcp://%[4]s"], send_proxy: 2}]}
`, cert, key, named(t, "app").URL, backend.Addr())

	behindLB := func(listener, client string) *tls.Conn {
		raw, err := net.Dial("tcp", h.addr(listener))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(raw, "PROXY TCP4 %s 10.0.0.1 51000 443\r\n", client)
		c := tls.Client(raw, p.client("gate.test"))
		if err := c.Handshake(); err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := behindLB("web", "203.0.113.7")
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: gate.test\r\nConnection: close\r\n\r\n")
	resp, _ := io.ReadAll(c)
	if !strings.Contains(string(resp), "xff=203.0.113.7") {
		t.Errorf("backend did not see the client from the PROXY header:\n%s", resp)
	}
	h.logs.waitLog(t, `"listener":"web"`, `"addr":"203.0.113.7:51000"`, `"pq":true`)

	c = behindLB("raw", "198.51.100.9")
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	io.ReadFull(c, buf)
	c.Close()
	if got := <-seen; got != "198.51.100.9:51000" || string(buf) != "ping" {
		t.Errorf("backend got PROXY source %q and echo %q", got, buf)
	}

	nolb, _ := net.Dial("tcp", h.addr("web"))
	tls.Client(nolb, p.client("gate.test")).Handshake()
	nolb.Close()
	h.logs.waitLog(t, `"connection rejected"`, `"reason":"proxy_header"`)
	quiet, _ := net.Dial("tcp", h.addr("raw"))
	quiet.Close()
	time.Sleep(50 * time.Millisecond)
	if m := h.metrics(); !strings.Contains(m, `pqgate_connections_rejected_total{listener="web",reason="proxy_header"} 1`+"\n") ||
		strings.Contains(m, `listener="raw",reason="proxy_header"`) {
		t.Errorf("rejections:\n%s", m)
	}
}
