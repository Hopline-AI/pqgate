// Command pqgate puts post-quantum TLS in front of, or behind, software that cannot be upgraded.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"
)

const version = "0.1.0"

func main() {
	var o options
	flag.StringVar(&o.listen, "listen", "", "address to accept connections on, e.g. :443")
	flag.StringVar(&o.cert, "cert", "", "certificate chain (PEM) for the listener; without it the listener takes plain TCP")
	flag.StringVar(&o.key, "key", "", "private key (PEM) for -cert")
	flag.StringVar(&o.clientCA, "client-ca", "", "require client certificates signed by this CA (PEM)")
	flag.StringVar(&o.to, "to", "", "backend: http://, https://, tcp:// or tls://host:port")
	flag.StringVar(&o.toCA, "to-ca", "", "CA (PEM) for the backend's certificate (default: system roots)")
	flag.StringVar(&o.toName, "to-name", "", "name to verify in the backend's certificate (default: the -to host)")
	flag.StringVar(&o.toCert, "to-cert", "", "client certificate (PEM) to present to the backend")
	flag.StringVar(&o.toKey, "to-key", "", "private key (PEM) for -to-cert")
	flag.StringVar(&o.policy, "policy", "prefer", "prefer: post-quantum first, classical ECDHE allowed and logged\nrequire: post-quantum key exchange and TLS 1.3 only")
	drain := flag.Duration("drain", 30*time.Second, "how long to wait for open connections on shutdown")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: pqgate -listen addr -to url [flags]\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("pqgate", version)
		return
	}

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	g, err := setup(log, o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqgate:", err)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", o.listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqgate:", err)
		os.Exit(1)
	}
	log.Info("listening", "version", version, "addr", ln.Addr().String(), "to", g.to.String(), "policy", o.policy,
		"tls_in", g.in != nil, "tls_out", g.out != nil)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); ln.Close() }()
	if err := g.serve(ln); err != nil {
		fmt.Fprintln(os.Stderr, "pqgate:", err)
		os.Exit(1)
	}
	log.Info("shutting down", "drain", drain.String())
	dctx, cancel := context.WithTimeout(context.Background(), *drain)
	defer cancel()
	g.shutdown(dctx)
}

type options struct {
	listen, cert, key, clientCA, to, toCA, toName, toCert, toKey, policy string
}

func setup(log *slog.Logger, o options) (*gate, error) {
	p, ok := policies[o.policy]
	if !ok {
		return nil, fmt.Errorf("unknown -policy %q: use prefer or require", o.policy)
	}
	if o.listen == "" || o.to == "" {
		return nil, errors.New("-listen and -to are required")
	}
	u, err := url.Parse(o.to)
	if err != nil || u.Host == "" || !slices.Contains([]string{"http", "https", "tcp", "tls"}, u.Scheme) {
		return nil, fmt.Errorf("-to %q: want http://, https://, tcp:// or tls://host:port", o.to)
	}
	if (u.Scheme == "tcp" || u.Scheme == "tls") && u.Port() == "" {
		return nil, fmt.Errorf("-to %q: give a port", o.to)
	}
	if (o.cert == "") != (o.key == "") || (o.toCert == "") != (o.toKey == "") {
		return nil, errors.New("give -cert with -key, and -to-cert with -to-key")
	}
	if o.clientCA != "" && o.cert == "" {
		return nil, errors.New("-client-ca needs -cert and -key")
	}
	plainOut := u.Scheme == "http" || u.Scheme == "tcp"
	if plainOut && (o.toCA != "" || o.toName != "" || o.toCert != "") {
		return nil, errors.New("-to-ca, -to-name and -to-cert need an https:// or tls:// backend")
	}
	if o.cert == "" && plainOut {
		return nil, errors.New("nothing to protect: give -cert and -key, or an https:// or tls:// backend")
	}

	g := &gate{to: u, log: log}
	if o.cert != "" {
		f := &certFile{cert: o.cert, key: o.key, log: log}
		if _, err := f.get(); err != nil {
			return nil, err
		}
		g.in = p.config()
		g.in.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return f.get() }
		if u.Scheme == "http" || u.Scheme == "https" {
			g.in.NextProtos = []string{"h2", "http/1.1"}
		}
		if o.clientCA != "" {
			if g.in.ClientCAs, err = loadPool(o.clientCA); err != nil {
				return nil, err
			}
			g.in.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}
	if !plainOut {
		g.out = p.config()
		g.out.ServerName = u.Hostname()
		if o.toName != "" {
			g.out.ServerName = o.toName
		}
		if o.toCA != "" {
			if g.out.RootCAs, err = loadPool(o.toCA); err != nil {
				return nil, err
			}
		}
		if o.toCert != "" {
			f := &certFile{cert: o.toCert, key: o.toKey, log: log}
			if _, err := f.get(); err != nil {
				return nil, err
			}
			g.out.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return f.get() }
		}
	}
	return g, nil
}

func loadPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no PEM certificates", path)
	}
	return pool, nil
}
