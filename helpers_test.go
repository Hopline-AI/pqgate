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
	ca   string
}

func newPKI(t *testing.T) *pki {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	p := &pki{t: t, dir: t.TempDir(), cert: cert, key: key, pool: pool}
	p.ca = p.write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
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

// crl writes a CRL revoking the given certificates.
func (p *pki) crl(name string, revoked ...tls.Certificate) string {
	var entries []x509.RevocationListEntry
	for _, c := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: c.Leaf.SerialNumber, RevocationTime: time.Now()})
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: n, ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
		RevokedCertificateEntries: entries,
	}, p.cert, p.key)
	if err != nil {
		p.t.Fatal(err)
	}
	return p.write(name, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
}

func (p *pki) client(serverName string, certs ...tls.Certificate) *tls.Config {
	return &tls.Config{RootCAs: p.pool, ServerName: serverName, Certificates: certs}
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// waitLog waits for a log line containing every part; lines are written after the peer sees the handshake finish.
func (l *logBuf) waitLog(t *testing.T, parts ...string) {
	t.Helper()
	for range 200 {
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

type harness struct {
	t      *testing.T
	s      *server
	path   string
	logs   *logBuf
	cancel context.CancelFunc
	done   chan error
}

// start writes yaml to a file and runs a server on it until the test ends.
func start(t *testing.T, yaml string, a ...any) *harness {
	t.Helper()
	h := &harness{t: t, path: filepath.Join(t.TempDir(), "pqgate.yaml"), logs: &logBuf{}, done: make(chan error, 1)}
	h.write(yaml, a...)
	load := func() (*config, error) { return loadConfig(h.path) }
	cfg, err := load()
	if err != nil {
		t.Fatal(err)
	}
	h.s = newServer(slog.New(slog.NewJSONHandler(h.logs, nil)), load)
	var ctx context.Context
	ctx, h.cancel = context.WithCancel(context.Background())
	go func() { h.done <- h.s.run(ctx, cfg, nil) }()
	for !h.s.ready.Load() {
		select {
		case err := <-h.done:
			t.Fatalf("server stopped: %v\n%s", err, h.logs)
		case <-time.After(5 * time.Millisecond):
		}
	}
	t.Cleanup(h.stop)
	return h
}

func (h *harness) write(yaml string, a ...any) {
	if err := os.WriteFile(h.path, fmt.Appendf(nil, yaml, a...), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) stop() {
	h.cancel()
	if err := <-h.done; err != nil {
		h.t.Error(err)
	}
	h.done <- nil
}

func (h *harness) addr(name string) string {
	h.s.mu.Lock()
	defer h.s.mu.Unlock()
	p, ok := h.s.ports[name]
	if !ok {
		h.t.Fatalf("no listener %s", name)
	}
	return p.ln.Addr().String()
}

func (h *harness) metrics() string {
	var b strings.Builder
	h.s.metrics.write(&b)
	return b.String()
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

// named is an HTTP backend that answers with its name and what it saw.
func named(t *testing.T, name string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s host=%s xff=%s subject=%s body=%s", name, r.Host, r.Header.Get("X-Forwarded-For"),
			r.Header.Get("X-Client-Cert-Subject"), body)
	}))
	t.Cleanup(s.Close)
	return s
}

func httpsClient(cfg *tls.Config) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}}
}

func get(t *testing.T, c *http.Client, url string) (int, string) {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
