package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type pki struct {
	t    *testing.T
	dir  string
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	p := &pki{t: t, dir: t.TempDir(), cert: cert, key: key, pool: pool}
	p.write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return p
}

func (p *pki) write(name string, data []byte) string {
	path := filepath.Join(p.dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		p.t.Fatal(err)
	}
	return path
}

// issue writes a leaf for cn (also valid for 127.0.0.1) and returns its cert and key paths.
func (p *pki) issue(name, cn string) (string, string) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: n, Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
	if err != nil {
		p.t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return p.write(name+".pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		p.write(name+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

func (p *pki) pair(name, cn string) tls.Certificate {
	c, k := p.issue(name, cn)
	pair, err := tls.LoadX509KeyPair(c, k)
	if err != nil {
		p.t.Fatal(err)
	}
	return pair
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// waitLog waits for a log line containing every part; log lines are written after the handshake returns to the peer.
func (l *logBuf) waitLog(t *testing.T, parts ...string) {
	t.Helper()
	for range 100 {
		for line := range strings.SplitSeq(l.String(), "\n") {
			if containsAll(line, parts) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no log line with %q in:\n%s", parts, l.String())
}

func containsAll(s string, parts []string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}

func startGate(t *testing.T, o options) (string, *logBuf) {
	t.Helper()
	logs := &logBuf{}
	o.listen = "127.0.0.1:0"
	if o.policy == "" {
		o.policy = "prefer"
	}
	g, err := setup(slog.New(slog.NewJSONHandler(logs, nil)), o)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { g.serve(ln); close(done) }()
	t.Cleanup(func() {
		ln.Close()
		<-done
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		g.shutdown(ctx)
	})
	return ln.Addr().String(), logs
}

func echoServer(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func TestInboundHTTP(t *testing.T) {
	p := newPKI(t)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s proto=%s xff=%s", r.Host, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-For"))
	}))
	defer backend.Close()
	cert, key := p.issue("gate", "app.example")
	addr, logs := startGate(t, options{cert: cert, key: key, to: backend.URL})

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: p.pool, ServerName: "app.example"}, ForceAttemptHTTP2: true}}
	req, _ := http.NewRequest("GET", "https://"+addr+"/x", nil)
	req.Host = "app.example"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if want := "host=app.example proto=https xff=127.0.0.1"; string(body) != want {
		t.Errorf("backend saw %q, want %q", body, want)
	}
	if resp.ProtoMajor != 2 || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("client got %s with %s, want HTTP/2 with X25519MLKEM768", resp.Proto, resp.TLS.CurveID)
	}
	logs.waitLog(t, `"side":"client"`, `"group":"X25519MLKEM768"`, `"pq":true`, `"sni":"app.example"`)
}

func TestPortCheckIsQuiet(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	addr, logs := startGate(t, options{cert: cert, key: key, to: "tcp://" + echoServer(t)})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	c2, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: p.pool, ServerName: "gate.test"})
	if err != nil {
		t.Fatal(err)
	}
	c2.Close()
	logs.waitLog(t, `"msg":"tls"`)
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(logs.String(), "handshake failed") {
		t.Errorf("a bare TCP connect was logged as a failed handshake:\n%s", logs)
	}
}

func TestPolicies(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	tls12 := &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}}
	rsaKex := &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}
	cbc := &tls.Config{MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}}
	only := func(id tls.CurveID) *tls.Config { return &tls.Config{CurvePreferences: []tls.CurveID{id}} }
	cases := []struct {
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
	}
	gates := map[string]string{}
	for _, pol := range []string{"prefer", "require"} {
		gates[pol], _ = startGate(t, options{cert: cert, key: key, to: "tcp://" + echoServer(t), policy: pol})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.client.RootCAs, c.client.ServerName = p.pool, "gate.test"
			conn, err := tls.Dial("tcp", gates[c.policy], c.client)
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
}

func TestInboundTCP(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	addr, _ := startGate(t, options{cert: cert, key: key, to: "tcp://" + echoServer(t), policy: "require"})
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: p.pool, ServerName: "gate.test"})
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
	ca := filepath.Join(p.dir, "ca.pem")
	get := func(addr string) (int, string) {
		resp, err := http.Get("http://" + addr + "/")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	addr, logs := startGate(t, options{to: pq.URL, toCA: ca, toName: "partner.test", policy: "require"})
	host := strings.TrimPrefix(pq.URL, "https://")
	if code, body := get(addr); code != 200 || body != "host="+host+" group=X25519MLKEM768" {
		t.Errorf("got %d %q", code, body)
	}
	logs.waitLog(t, `"side":"backend"`, `"group":"X25519MLKEM768"`, `"pq":true`)

	addr, logs = startGate(t, options{to: classical.URL, toCA: ca, toName: "partner.test", policy: "require"})
	if code, _ := get(addr); code != http.StatusBadGateway {
		t.Errorf("classical upstream under require: got %d, want 502", code)
	}
	logs.waitLog(t, `"handshake failed"`, `"side":"backend"`)

	addr, logs = startGate(t, options{to: classical.URL, toCA: ca, toName: "partner.test", policy: "prefer"})
	if code, _ := get(addr); code != 200 {
		t.Errorf("classical upstream under prefer: got %d, want 200", code)
	}
	logs.waitLog(t, `"side":"backend"`, `"group":"X25519"`, `"pq":false`)
}

func TestMutualTLS(t *testing.T) {
	p := newPKI(t)
	ca := filepath.Join(p.dir, "ca.pem")

	// Outbound: the gate presents a client certificate to a partner that requires one.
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
	toCert, toKey := p.issue("bank", "bank.test")
	addr, _ := startGate(t, options{to: "tls://" + ln.Addr().String(), toCA: ca, toName: "partner.test", toCert: toCert, toKey: toKey})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(c)
	c.Close()
	if string(got) != "hello bank.test" {
		t.Errorf("partner said %q", got)
	}

	// Inbound: the gate requires a client certificate.
	cert, key := p.issue("gate", "gate.test")
	addr, logs := startGate(t, options{cert: cert, key: key, clientCA: ca, to: "tcp://" + echoServer(t)})
	try := func(certs []tls.Certificate) error {
		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: p.pool, ServerName: "gate.test", Certificates: certs})
		if err != nil {
			return err
		}
		defer c.Close()
		c.Write([]byte("ping"))
		buf := make([]byte, 4)
		_, err = io.ReadFull(c, buf)
		return err
	}
	if err := try(nil); err == nil {
		t.Error("connected without a client certificate")
	}
	if err := try([]tls.Certificate{p.pair("teller", "teller.test")}); err != nil {
		t.Errorf("with a client certificate: %v", err)
	}
	logs.waitLog(t, `"client_cert":"CN=teller.test"`)
}

func TestCertReload(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "old.test")
	addr, logs := startGate(t, options{cert: cert, key: key, to: "tcp://" + echoServer(t)})
	served := func() string {
		c, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: p.pool, ServerName: "127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	if got := served(); got != "old.test" {
		t.Fatalf("served %s", got)
	}
	bump := func() {
		later := time.Now().Add(time.Minute)
		os.Chtimes(cert, later, later)
		os.Chtimes(key, later, later)
	}
	newCert, newKey := p.issue("next", "new.test")
	for src, dst := range map[string]string{newCert: cert, newKey: key} {
		b, _ := os.ReadFile(src)
		os.WriteFile(dst, b, 0o600)
	}
	bump()
	if got := served(); got != "new.test" {
		t.Fatalf("after renewal served %s, want new.test", got)
	}
	os.WriteFile(cert, []byte("garbage"), 0o600)
	later := time.Now().Add(2 * time.Minute)
	os.Chtimes(cert, later, later)
	if got := served(); got != "new.test" {
		t.Fatalf("after a broken write served %s, want the last good certificate", got)
	}
	logs.waitLog(t, "certificate reload failed")
}

func TestSetupErrors(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	for _, o := range []options{
		{to: "tcp://127.0.0.1:1", cert: cert, key: key},                         // no -listen
		{listen: ":0", to: "ftp://x:21", cert: cert, key: key},                  // unknown scheme
		{listen: ":0", to: "tcp://x", cert: cert, key: key},                     // no port
		{listen: ":0", to: "tcp://x:1"},                                         // plain on both sides
		{listen: ":0", to: "tcp://x:1", cert: cert},                             // cert without key
		{listen: ":0", to: "http://x", cert: cert, key: key, toCA: cert},        // backend CA for a plain backend
		{listen: ":0", to: "tls://x:1", clientCA: cert},                         // client CA without a certificate
		{listen: ":0", to: "tls://x:1", policy: "cnsa2"},                        // unknown policy
		{listen: ":0", to: "tcp://x:1", cert: cert + ".missing", key: key},      // unreadable certificate
		{listen: ":0", to: "tls://x:1", toCert: cert, toKey: key, toCA: "nope"}, // unreadable CA
	} {
		if o.policy == "" {
			o.policy = "prefer"
		}
		if _, err := setup(slog.New(slog.DiscardHandler), o); err == nil {
			t.Errorf("setup(%+v) succeeded", o)
		}
	}
}
