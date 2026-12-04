package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"
)

var pqGroups = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024}

type policy struct {
	groups []tls.CurveID
	min    uint16
}

var policies = map[string]policy{
	"prefer":  {slices.Concat(pqGroups, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}), tls.VersionTLS12},
	"require": {pqGroups, tls.VersionTLS13},
}

// TLS 1.2 fallback under "prefer": forward-secret AEAD suites only.
var tls12Suites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

func (p policy) config() *tls.Config {
	return &tls.Config{MinVersion: p.min, CurvePreferences: p.groups, CipherSuites: tls12Suites}
}

func isPQ(id tls.CurveID) bool { return slices.Contains(pqGroups, id) }

// gate accepts connections (TLS when in is set) and forwards them to `to`:
// http and https backends through a reverse proxy, tcp and tls ones byte for byte.
type gate struct {
	in   *tls.Config
	to   *url.URL
	out  *tls.Config
	log  *slog.Logger
	wg   sync.WaitGroup
	http *http.Server
}

func (g *gate) serve(ln net.Listener) error {
	var q *connQueue
	if g.to.Scheme == "http" || g.to.Scheme == "https" {
		q = &connQueue{c: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}
		g.http = &http.Server{
			Handler:           g.proxy(),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       2 * time.Minute,
			ErrorLog:          slog.NewLogLogger(g.log.Handler(), slog.LevelWarn),
		}
		go g.http.Serve(q)
	}
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			g.log.Warn("accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		g.wg.Add(1)
		go func() {
			defer g.wg.Done()
			g.handle(c, q)
		}()
	}
}

func (g *gate) handle(c net.Conn, q *connQueue) {
	if g.in != nil {
		t := tls.Server(c, g.in)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := t.HandshakeContext(ctx)
		cancel()
		if err != nil {
			if !errors.Is(err, io.EOF) { // closed before a ClientHello: a port check, not a client
				g.log.Warn("handshake failed", "side", "client", "addr", c.RemoteAddr().String(), "err", err)
			}
			c.Close()
			return
		}
		g.logTLS("client", c.RemoteAddr().String(), t.ConnectionState())
		c = t
	}
	if q != nil {
		q.push(c)
		return
	}
	b, err := g.dial(context.Background(), "tcp", g.to.Host)
	if err != nil {
		c.Close()
		return
	}
	pipe(c, b)
}

func (g *gate) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if g.out == nil {
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			g.log.Warn("backend failed", "addr", addr, "err", err)
		}
		return c, err
	}
	c, err := (&tls.Dialer{NetDialer: d, Config: g.out}).DialContext(ctx, network, addr)
	if err != nil {
		g.log.Warn("handshake failed", "side", "backend", "addr", addr, "err", err)
		return nil, err
	}
	g.logTLS("backend", addr, c.(*tls.Conn).ConnectionState())
	return c, nil
}

func (g *gate) logTLS(side, addr string, s tls.ConnectionState) {
	attrs := []any{"side", side, "addr", addr, "version", tls.VersionName(s.Version),
		"group", s.CurveID.String(), "pq", isPQ(s.CurveID), "cipher", tls.CipherSuiteName(s.CipherSuite)}
	if s.ServerName != "" && side == "client" {
		attrs = append(attrs, "sni", s.ServerName)
	}
	if len(s.PeerCertificates) > 0 && side == "client" {
		attrs = append(attrs, "client_cert", s.PeerCertificates[0].Subject.String())
	}
	g.log.Info("tls", attrs...)
}

func (g *gate) proxy() http.Handler {
	t := &http.Transport{MaxIdleConnsPerHost: 64, IdleConnTimeout: 90 * time.Second}
	if g.out != nil {
		t.DialTLSContext = g.dial
	} else {
		t.DialContext = g.dial
	}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(g.to)
			if g.in != nil {
				r.Out.Host = r.In.Host // clients asked for the public name; outbound, the backend's name is the right one
			}
			r.SetXForwarded()
		},
		Transport: t,
		ErrorLog:  slog.NewLogLogger(g.log.Handler(), slog.LevelWarn),
	}
}

// shutdown stops the HTTP server and waits for open connections until ctx ends.
func (g *gate) shutdown(ctx context.Context) {
	if g.http != nil {
		g.http.Shutdown(ctx)
	}
	done := make(chan struct{})
	go func() { g.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func pipe(a, b net.Conn) {
	done := make(chan struct{})
	go func() { copyHalf(b, a); close(done) }()
	copyHalf(a, b)
	<-done
	a.Close()
	b.Close()
}

func copyHalf(dst, src net.Conn) {
	io.Copy(dst, src)
	if c, ok := dst.(interface{ CloseWrite() error }); ok {
		c.CloseWrite()
	} else {
		dst.Close()
	}
}

// connQueue hands connections that already finished their handshake to http.Server.
type connQueue struct {
	c    chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func (q *connQueue) push(c net.Conn) {
	select {
	case q.c <- c:
	case <-q.done:
		c.Close()
	}
}

func (q *connQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.c:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}

func (q *connQueue) Close() error   { q.once.Do(func() { close(q.done) }); return nil }
func (q *connQueue) Addr() net.Addr { return q.addr }

// certFile reloads a certificate when either file changes, so renewals need no restart.
type certFile struct {
	cert, key string
	log       *slog.Logger
	mu        sync.Mutex
	mod       time.Time
	c         *tls.Certificate
}

func (f *certFile) get() (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ci, err1 := os.Stat(f.cert)
	ki, err2 := os.Stat(f.key)
	if err := errors.Join(err1, err2); err != nil {
		if f.c != nil {
			return f.c, nil
		}
		return nil, err
	}
	mod := ci.ModTime()
	if ki.ModTime().After(mod) {
		mod = ki.ModTime()
	}
	if f.c != nil && mod.Equal(f.mod) {
		return f.c, nil
	}
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		if f.c != nil {
			f.log.Warn("certificate reload failed, keeping the old one", "cert", f.cert, "err", err)
			return f.c, nil
		}
		return nil, err
	}
	if f.c != nil {
		f.log.Info("certificate reloaded", "cert", f.cert)
	}
	f.c, f.mod = &c, mod
	return f.c, nil
}
