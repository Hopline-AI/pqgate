package main

import (
	"cmp"
	"context"
	"crypto/fips140"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const backendCooldown = 10 * time.Second

type server struct {
	log       *slog.Logger
	metrics   *metrics
	load      func() (*config, error)
	started   *config
	access    bool
	adminAddr string
	mu        sync.Mutex
	ports     map[string]*port
	conns     sync.WaitGroup
	ready     atomic.Bool
}

// port is a bound listening socket. Its listener settings can be swapped by a reload.
type port struct {
	addr   string
	ln     net.Listener
	cur    atomic.Pointer[listener]
	queue  *connQueue
	http   *http.Server
	active atomic.Int64
	total  atomic.Int64
	rx, tx atomic.Int64
}

type listener struct {
	cfg        listenerConfig
	in         *tls.Config
	certs      certStore
	crl        *fileCache[*revocations]
	routes     map[string]*route
	def        *route
	sem        chan struct{}
	lastReject atomic.Int64
}

type route struct {
	cfg      routeConfig
	scheme   string
	backends []*backend
	next     atomic.Uint64
	proxy    http.Handler
}

type backend struct {
	url       *url.URL
	addr      string
	tls       *tls.Config
	downUntil atomic.Int64
}

func newServer(log *slog.Logger, load func() (*config, error)) *server {
	s := &server{log: log, metrics: newMetrics(), load: load, ports: map[string]*port{}}
	s.metrics.set("pqgate_build_info", 1, "version", version, "go_version", runtime.Version(), "fips140", strconv.FormatBool(fips140.Enabled()))
	s.metrics.collect("pqgate_connections_active", "gauge", "Open client connections.", s.portSamples(func(p *port) float64 { return float64(p.active.Load()) }))
	s.metrics.collect("pqgate_connections_total", "counter", "Accepted client connections.", s.portSamples(func(p *port) float64 { return float64(p.total.Load()) }))
	s.metrics.collect("pqgate_received_bytes_total", "counter", "Bytes received from clients, TLS overhead included.", s.portSamples(func(p *port) float64 { return float64(p.rx.Load()) }))
	s.metrics.collect("pqgate_sent_bytes_total", "counter", "Bytes sent to clients, TLS overhead included.", s.portSamples(func(p *port) float64 { return float64(p.tx.Load()) }))
	s.metrics.collect("pqgate_backend_up", "gauge", "1 unless the backend failed in the last 10 seconds.", func() []sample {
		var out []sample
		now := time.Now().UnixNano()
		s.eachListener(func(l *listener) {
			for _, r := range l.allRoutes() {
				for _, b := range r.backends {
					out = append(out, sample{[]string{"listener", l.cfg.Name, "backend", b.url.String()}, b2f(b.downUntil.Load() <= now)})
				}
			}
		})
		return out
	})
	s.metrics.collect("pqgate_certificate_expiry_timestamp_seconds", "gauge", "When each listener certificate expires (Unix time).", func() []sample {
		var out []sample
		s.eachListener(func(l *listener) {
			for _, f := range l.certs {
				if c, ok := f.peek(); ok && c.Leaf != nil {
					out = append(out, sample{[]string{"listener", l.cfg.Name, "file", f.paths[0]}, float64(c.Leaf.NotAfter.Unix())})
				}
			}
		})
		return out
	})
	s.metrics.collect("pqgate_client_crl_next_update_timestamp_seconds", "gauge", "When the client CRL is due to be replaced (Unix time).", func() []sample {
		var out []sample
		s.eachListener(func(l *listener) {
			if l.crl == nil {
				return
			}
			if r, ok := l.crl.peek(); ok {
				out = append(out, sample{[]string{"listener", l.cfg.Name}, float64(r.nextUpdate.Unix())})
			}
		})
		return out
	})
	return s
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (s *server) eachListener(fn func(*listener)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.ports {
		fn(p.cur.Load())
	}
}

func (s *server) portSamples(v func(*port) float64) func() []sample {
	return func() []sample {
		s.mu.Lock()
		defer s.mu.Unlock()
		var out []sample
		for name, p := range s.ports {
			out = append(out, sample{[]string{"listener", name}, v(p)})
		}
		return out
	}
}

// run serves until ctx is done, reloading on each value from reload, then drains.
func (s *server) run(ctx context.Context, cfg *config, reload <-chan struct{}) error {
	s.started, s.access = cfg, cfg.Log.Access
	if err := s.apply(cfg); err != nil {
		s.closePorts()
		return err
	}
	var admin *http.Server
	if cfg.Admin.Listen != "" {
		ln, err := net.Listen("tcp", cfg.Admin.Listen)
		if err != nil {
			s.closePorts()
			return fmt.Errorf("admin: %w", err)
		}
		admin = &http.Server{Handler: s.adminHandler(), ReadHeaderTimeout: 10 * time.Second}
		go admin.Serve(ln)
		s.adminAddr = ln.Addr().String()
		s.log.Info("admin listening", "addr", s.adminAddr)
	}
	s.ready.Store(true)
	for {
		select {
		case <-reload:
			s.reload()
			continue
		case <-ctx.Done():
		}
		break
	}
	s.ready.Store(false)
	s.log.Info("shutting down", "drain", cfg.DrainTimeout.String())
	dctx, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
	defer cancel()
	var wg sync.WaitGroup
	s.mu.Lock()
	for _, p := range s.ports {
		p.ln.Close()
		wg.Go(func() { p.http.Shutdown(dctx) })
	}
	s.mu.Unlock()
	wg.Go(func() {
		done := make(chan struct{})
		go func() { s.conns.Wait(); close(done) }()
		select {
		case <-done:
		case <-dctx.Done():
			s.log.Warn("drain timeout reached, closing open connections")
		}
	})
	wg.Wait()
	if admin != nil {
		admin.Close()
	}
	return nil
}

func (s *server) reload() error {
	cfg, err := s.load()
	if err == nil {
		err = s.apply(cfg)
	}
	if err != nil {
		s.metrics.add("pqgate_config_reloads_total", 1, "result", "failure")
		s.log.Error("reload failed, keeping the running configuration", "err", err)
		return err
	}
	if cfg.Admin != s.started.Admin || cfg.Log != s.started.Log || cfg.DrainTimeout != s.started.DrainTimeout {
		s.log.Warn("admin, log and drain_timeout changes take effect after a restart")
	}
	s.metrics.add("pqgate_config_reloads_total", 1, "result", "success")
	s.log.Info("configuration reloaded", "listeners", len(cfg.Listeners))
	return nil
}

// apply builds every listener first, so an invalid file or certificate changes nothing,
// then swaps settings on bound ports, closes removed ones and opens new ones.
func (s *server) apply(cfg *config) error {
	built := map[string]*listener{}
	for _, lc := range cfg.Listeners {
		l, err := s.buildListener(lc)
		if err != nil {
			return fmt.Errorf("listener %s: %w", lc.Name, err)
		}
		built[lc.Name] = l
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for name, p := range s.ports {
		if l, ok := built[name]; !ok || l.cfg.Listen != p.addr {
			p.ln.Close()
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), cfg.DrainTimeout)
				defer cancel()
				p.http.Shutdown(ctx)
			}()
			delete(s.ports, name)
			s.log.Info("listener closed", "listener", name)
		}
	}
	var errs []error
	for _, lc := range cfg.Listeners {
		l := built[lc.Name]
		if p, ok := s.ports[lc.Name]; ok {
			p.cur.Store(l)
			continue
		}
		p, err := s.open(l)
		if err != nil {
			errs = append(errs, fmt.Errorf("listener %s: %w", lc.Name, err))
			continue
		}
		s.ports[lc.Name] = p
	}
	return errors.Join(errs...)
}

func (s *server) closePorts() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.ports {
		p.ln.Close()
		p.http.Close()
	}
}

func (s *server) open(l *listener) (*port, error) {
	ln, err := net.Listen("tcp", l.cfg.Listen)
	if err != nil {
		return nil, err
	}
	p := &port{addr: l.cfg.Listen, ln: ln, queue: &connQueue{c: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}}
	p.cur.Store(l)
	p.http = &http.Server{
		Handler:           s.httpHandler(p),
		ReadHeaderTimeout: l.cfg.HandshakeTimeout,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(s.log.With("listener", l.cfg.Name).Handler(), slog.LevelWarn),
	}
	go p.http.Serve(p.queue)
	go s.accept(p)
	s.log.Info("listening", "listener", l.cfg.Name, "addr", ln.Addr().String(), "policy", l.cfg.Policy, "tls", l.in != nil, "proxy_protocol", l.cfg.ProxyProtocol)
	return p, nil
}

func (s *server) buildListener(lc listenerConfig) (*listener, error) {
	l := &listener{cfg: lc, routes: map[string]*route{}, sem: make(chan struct{}, lc.MaxConnections)}
	p := policies[lc.Policy]
	if t := lc.TLS; t != nil {
		for _, cc := range t.Certificates {
			f, err := newFileCache(s.log, loadKeyPair(cc.Cert, cc.Key), cc.Cert, cc.Key)
			if err != nil {
				return nil, err
			}
			l.certs = append(l.certs, f)
		}
		base := p.config()
		base.GetCertificate = l.certs.get
		if t.ClientCA != "" {
			pool, cas, err := loadPool(t.ClientCA)
			if err != nil {
				return nil, err
			}
			base.ClientCAs, base.ClientAuth = pool, tls.RequireAndVerifyClientCert
			if t.ClientCRL != "" {
				if l.crl, err = newFileCache(s.log, loadCRL(t.ClientCRL, cas), t.ClientCRL); err != nil {
					return nil, err
				}
				if r, _ := l.crl.peek(); time.Now().After(r.nextUpdate) {
					s.log.Warn("client CRL is past its next update", "listener", lc.Name, "file", t.ClientCRL)
				}
				base.VerifyPeerCertificate = func(_ [][]byte, chains [][]*x509.Certificate) error {
					r, err := l.crl.get()
					if err != nil {
						return err
					}
					if r.has(chains[0][0]) {
						return errors.New("client certificate revoked")
					}
					return nil
				}
			}
		}
		withH2 := base.Clone()
		withH2.NextProtos = []string{"h2", "http/1.1"}
		l.in = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if r := l.route(h.ServerName); r != nil && r.proxy != nil {
				return withH2, nil
			}
			return base, nil
		}}
	}
	for _, rc := range lc.Routes {
		r, err := s.buildRoute(lc, rc, p)
		if err != nil {
			return nil, err
		}
		if len(rc.SNI) == 0 {
			l.def = r
		}
		for _, n := range rc.SNI {
			l.routes[strings.ToLower(n)] = r
		}
	}
	return l, nil
}

// route picks the route for a server name: exact match, then a *.domain wildcard, then the default.
func (l *listener) route(sni string) *route {
	sni = strings.ToLower(sni)
	if r, ok := l.routes[sni]; ok {
		return r
	}
	if _, rest, ok := strings.Cut(sni, "."); ok {
		if r, ok := l.routes["*."+rest]; ok {
			return r
		}
	}
	return l.def
}

func (l *listener) allRoutes() []*route {
	var out []*route
	seen := map[*route]bool{}
	for _, r := range l.routes {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	if l.def != nil && !seen[l.def] {
		out = append(out, l.def)
	}
	return out
}

func (s *server) buildRoute(lc listenerConfig, rc routeConfig, p policy) (*route, error) {
	r := &route{cfg: rc}
	var clientCert *fileCache[*tls.Certificate]
	if bt := rc.BackendTLS; bt.Cert != "" {
		var err error
		if clientCert, err = newFileCache(s.log, loadKeyPair(bt.Cert, bt.Key), bt.Cert, bt.Key); err != nil {
			return nil, err
		}
	}
	var roots *x509.CertPool
	if rc.BackendTLS.CA != "" {
		var err error
		if roots, _, err = loadPool(rc.BackendTLS.CA); err != nil {
			return nil, err
		}
	}
	for _, to := range rc.To {
		u, err := url.Parse(to)
		if err != nil {
			return nil, err
		}
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		b := &backend{url: u, addr: net.JoinHostPort(u.Hostname(), port)}
		if u.Scheme == "https" || u.Scheme == "tls" {
			b.tls = p.config()
			b.tls.ServerName = cmp.Or(rc.BackendTLS.Name, u.Hostname())
			b.tls.RootCAs = roots
			if clientCert != nil {
				b.tls.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return clientCert.get() }
			}
		}
		r.scheme = u.Scheme
		r.backends = append(r.backends, b)
	}
	if r.scheme == "http" || r.scheme == "https" {
		r.proxy = s.reverseProxy(lc, r)
	}
	return r, nil
}

// order returns the backends to try: round robin, healthy ones first.
func (r *route) order() []*backend {
	n := len(r.backends)
	start := int(r.next.Add(1)-1) % n
	now := time.Now().UnixNano()
	var up, down []*backend
	for i := range n {
		b := r.backends[(start+i)%n]
		if b.downUntil.Load() > now {
			down = append(down, b)
		} else {
			up = append(up, b)
		}
	}
	return append(up, down...)
}

func (s *server) accept(p *port) {
	for {
		c, err := p.ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			s.log.Warn("accept failed", "addr", p.addr, "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		l := p.cur.Load()
		select {
		case l.sem <- struct{}{}:
		default:
			s.reject(l, c, "limit", nil)
			continue
		}
		p.active.Add(1)
		p.total.Add(1)
		tc := &trackedConn{Conn: c, p: p, release: func() { <-l.sem; p.active.Add(-1) }}
		s.conns.Add(1)
		go func() {
			defer s.conns.Done()
			s.handle(p, l, tc)
		}()
	}
}

// reject closes a connection and counts it; the log line is limited to one per 10 seconds per listener.
func (s *server) reject(l *listener, c net.Conn, reason string, err error) {
	c.Close()
	s.metrics.add("pqgate_connections_rejected_total", 1, "listener", l.cfg.Name, "reason", reason)
	now := time.Now().UnixNano()
	if last := l.lastReject.Load(); now-last > int64(10*time.Second) && l.lastReject.CompareAndSwap(last, now) {
		attrs := []any{"listener", l.cfg.Name, "reason", reason, "addr", c.RemoteAddr().String()}
		if err != nil {
			attrs = append(attrs, "err", err)
		}
		s.log.Warn("connection rejected", attrs...)
	}
}

func (s *server) handle(p *port, l *listener, c net.Conn) {
	deadline := time.Now().Add(l.cfg.HandshakeTimeout)
	if l.cfg.ProxyProtocol {
		c.SetReadDeadline(deadline)
		pc, err := readProxyHeader(c)
		if errors.Is(err, io.EOF) { // a health check that connected and left
			c.Close()
			return
		}
		if err != nil {
			s.reject(l, c, "proxy_header", err)
			return
		}
		pc.SetReadDeadline(time.Time{})
		c = pc
	}
	sni := ""
	if l.in != nil {
		t := tls.Server(c, l.in)
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		err := t.HandshakeContext(ctx)
		cancel()
		if err != nil {
			s.handshakeFailed(l.cfg.Name, "client", c.RemoteAddr().String(), err)
			c.Close()
			return
		}
		st := t.ConnectionState()
		sni = st.ServerName
		s.logTLS(l.cfg.Name, "client", c.RemoteAddr().String(), st)
		c = t
	}
	r := l.route(sni)
	if r == nil {
		s.reject(l, c, "no_route", fmt.Errorf("no route for server name %q", sni))
		return
	}
	if r.proxy != nil {
		p.queue.push(c)
		return
	}
	start := time.Now()
	for _, b := range r.order() {
		bc, err := s.dial(context.Background(), l.cfg.Name, b, r.cfg.SendProxy, c.RemoteAddr(), c.LocalAddr())
		if err != nil {
			continue
		}
		in, out := pipe(c, bc, l.cfg.IdleTimeout)
		if s.access {
			s.log.Info("connection", "listener", l.cfg.Name, "client", c.RemoteAddr().String(), "sni", sni, "backend", b.addr,
				"bytes_in", in, "bytes_out", out, "duration_ms", time.Since(start).Milliseconds())
		}
		return
	}
	c.Close()
}

type backendError struct{ error }

func (e backendError) Unwrap() error { return e.error }

// dial connects to a backend, writes a PROXY header if asked, and does the TLS handshake for https and tls backends.
// A failure marks the backend down for backendCooldown.
func (s *server) dial(ctx context.Context, listener string, b *backend, sendProxy int, src, dst net.Addr) (net.Conn, error) {
	fail := func(stage string, err error) (net.Conn, error) {
		b.downUntil.Store(time.Now().Add(backendCooldown).UnixNano())
		s.metrics.add("pqgate_backend_errors_total", 1, "listener", listener, "backend", b.url.String(), "stage", stage)
		if stage != "tls" {
			s.log.Warn("backend failed", "listener", listener, "backend", b.addr, "stage", stage, "err", err)
		}
		return nil, backendError{err}
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	c, err := d.DialContext(ctx, "tcp", b.addr)
	if err != nil {
		return fail("connect", err)
	}
	if sendProxy > 0 {
		if err := writeProxyHeader(c, sendProxy, src, dst); err != nil {
			c.Close()
			return fail("proxy_header", err)
		}
	}
	if b.tls == nil {
		return c, nil
	}
	t := tls.Client(c, b.tls)
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := t.HandshakeContext(hctx); err != nil {
		c.Close()
		s.handshakeFailed(listener, "backend", b.addr, err)
		return fail("tls", err)
	}
	s.logTLS(listener, "backend", b.addr, t.ConnectionState())
	return t, nil
}

func (s *server) logTLS(listener, side, addr string, st tls.ConnectionState) {
	pq := isPQ(st.CurveID)
	attrs := []any{"listener", listener, "side", side, "addr", addr, "version", tls.VersionName(st.Version),
		"group", st.CurveID.String(), "pq", pq, "cipher", tls.CipherSuiteName(st.CipherSuite)}
	if side == "client" && st.ServerName != "" {
		attrs = append(attrs, "sni", st.ServerName)
	}
	if side == "client" && len(st.PeerCertificates) > 0 {
		attrs = append(attrs, "client_cert", st.PeerCertificates[0].Subject.String())
	}
	s.log.Info("tls", attrs...)
	s.metrics.add("pqgate_handshakes_total", 1, "listener", listener, "side", side, "group", st.CurveID.String(),
		"version", tls.VersionName(st.Version), "pq", strconv.FormatBool(pq))
}

func (s *server) handshakeFailed(listener, side, addr string, err error) {
	reason := classify(err)
	if reason == "closed" {
		return
	}
	s.log.Warn("handshake failed", "listener", listener, "side", side, "addr", addr, "reason", reason, "err", err)
	s.metrics.add("pqgate_handshake_failures_total", 1, "listener", listener, "side", side, "reason", reason)
}

var clientCertHeaders = []string{"Client-Cert", "Client-Cert-Chain", "X-Client-Cert-Subject"}

func (s *server) reverseProxy(lc listenerConfig, r *route) http.Handler {
	byAddr := map[string]*backend{}
	for _, b := range r.backends {
		byAddr[b.addr] = b
	}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		return s.dial(ctx, lc.Name, byAddr[addr], 0, nil, nil)
	}
	t := &http.Transport{MaxIdleConnsPerHost: 256, IdleConnTimeout: 90 * time.Second, ExpectContinueTimeout: time.Second}
	if r.scheme == "https" {
		t.DialTLSContext = dial
	} else {
		t.DialContext = dial
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(r.backends[0].url)
			if lc.TLS != nil {
				pr.Out.Host = pr.In.Host // clients asked for the public name; outbound, the backend's own name is right
			}
			pr.SetXForwarded()
			for _, h := range clientCertHeaders {
				pr.Out.Header.Del(h)
			}
			if r.cfg.ForwardClientCert && pr.In.TLS != nil && len(pr.In.TLS.PeerCertificates) > 0 {
				c := pr.In.TLS.PeerCertificates[0]
				pr.Out.Header.Set("Client-Cert", ":"+base64.StdEncoding.EncodeToString(c.Raw)+":") // RFC 9440
				pr.Out.Header.Set("X-Client-Cert-Subject", c.Subject.String())
			}
		},
		Transport: failover{r, t},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			s.log.Warn("proxy error", "listener", lc.Name, "path", req.URL.Path, "err", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
}

// failover sends a request to the next backend when the connection itself fails,
// which is safe for any method because nothing was sent.
type failover struct {
	r *route
	t *http.Transport
}

func (f failover) RoundTrip(req *http.Request) (*http.Response, error) {
	var body io.ReadCloser
	if req.Body != nil && req.Body != http.NoBody {
		body = retryBody{req.Body}
	}
	var err error
	for _, b := range f.r.order() {
		r2 := *req
		u := *req.URL
		u.Host = b.addr
		r2.URL = &u
		if body != nil {
			r2.Body = body
		}
		var resp *http.Response
		if resp, err = f.t.RoundTrip(&r2); err == nil {
			return resp, nil
		}
		if !errors.As(err, new(backendError)) || req.Context().Err() != nil {
			return nil, err
		}
	}
	return nil, err
}

// retryBody keeps a request body open across failed connection attempts, which happen before
// any of it is sent. The transport closes the body on every error; the HTTP server closes the
// real one when the handler returns.
type retryBody struct{ io.ReadCloser }

func (retryBody) Close() error { return nil }

func (s *server) httpHandler(p *port) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		l := p.cur.Load()
		sni := ""
		if req.TLS != nil {
			sni = req.TLS.ServerName
		}
		r := l.route(sni)
		if r == nil || r.proxy == nil {
			http.Error(w, "no HTTP route for this name", http.StatusMisdirectedRequest)
			return
		}
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		r.proxy.ServeHTTP(sw, req)
		d := time.Since(start)
		code := cmp.Or(sw.code, http.StatusOK)
		s.metrics.add("pqgate_http_requests_total", 1, "listener", l.cfg.Name, "code", strconv.Itoa(code))
		s.metrics.observe("pqgate_http_request_duration_seconds", d.Seconds(), "listener", l.cfg.Name)
		if s.access {
			s.log.Info("request", "listener", l.cfg.Name, "client", req.RemoteAddr, "method", req.Method, "host", req.Host,
				"path", req.URL.Path, "proto", req.Proto, "status", code, "bytes", sw.n, "duration_ms", d.Milliseconds())
		}
	})
}

type statusWriter struct {
	http.ResponseWriter
	code int
	n    int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 && code >= 200 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.n += int64(n)
	return n, err
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		s.metrics.write(w)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ready")
	})
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, _ *http.Request) {
		if err := s.reload(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(w, "reloaded")
	})
	return mux
}

// trackedConn counts bytes and releases its connection slot once, on Close.
type trackedConn struct {
	net.Conn
	p       *port
	once    sync.Once
	release func()
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.p.rx.Add(int64(n))
	return n, err
}

func (c *trackedConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.p.tx.Add(int64(n))
	return n, err
}

func (c *trackedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}

// pipe copies both ways until both sides finish or nothing moves for idle, and returns the bytes copied each way.
func pipe(client, backend net.Conn, idle time.Duration) (in, out int64) {
	t := time.AfterFunc(idle, func() { client.Close(); backend.Close() })
	defer t.Stop()
	done := make(chan int64)
	go func() { done <- copyHalf(backend, client, t, idle) }()
	out = copyHalf(client, backend, t, idle)
	in = <-done
	client.Close()
	backend.Close()
	return in, out
}

func copyHalf(dst, src net.Conn, t *time.Timer, idle time.Duration) int64 {
	buf := make([]byte, 16<<10)
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			t.Reset(idle)
			if _, werr := dst.Write(buf[:k]); werr != nil {
				break
			}
			n += int64(k)
		}
		if err != nil {
			break
		}
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		dst.Close()
	}
	return n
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
