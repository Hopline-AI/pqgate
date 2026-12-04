package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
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

// fileCache holds a value loaded from files and reloads it when any of them changes,
// so renewed certificates and CRLs take effect without a restart. A failed reload
// keeps the last good value.
type fileCache[T any] struct {
	paths  []string
	load   func() (T, error)
	log    *slog.Logger
	mu     sync.Mutex
	mod    time.Time
	badMod time.Time
	val    T
	ok     bool
}

func newFileCache[T any](log *slog.Logger, load func() (T, error), paths ...string) (*fileCache[T], error) {
	f := &fileCache[T]{paths: paths, load: load, log: log}
	_, err := f.get()
	return f, err
}

func (f *fileCache[T]) get() (T, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var mod time.Time
	for _, p := range f.paths {
		fi, err := os.Stat(p)
		if err != nil {
			if f.ok {
				return f.val, nil
			}
			return f.val, err
		}
		if fi.ModTime().After(mod) {
			mod = fi.ModTime()
		}
	}
	if f.ok && (mod.Equal(f.mod) || mod.Equal(f.badMod)) {
		return f.val, nil
	}
	v, err := f.load()
	if err != nil {
		if f.ok {
			f.badMod = mod
			f.log.Warn("reload failed, keeping the last good copy", "file", f.paths[0], "err", err)
			return f.val, nil
		}
		return f.val, err
	}
	if f.ok {
		f.log.Info("reloaded", "file", f.paths[0])
	}
	f.val, f.mod, f.ok = v, mod, true
	return v, nil
}

// peek returns the current value without checking the files.
func (f *fileCache[T]) peek() (T, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.val, f.ok
}

func loadKeyPair(cert, key string) func() (*tls.Certificate, error) {
	return func() (*tls.Certificate, error) {
		c, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", cert, err)
		}
		return &c, nil
	}
}

type certStore []*fileCache[*tls.Certificate]

// get returns the first certificate that suits the client, or the first one loaded.
func (cs certStore) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	var first *tls.Certificate
	for _, f := range cs {
		c, err := f.get()
		if err != nil {
			continue
		}
		if first == nil {
			first = c
		}
		if hello == nil || hello.SupportsCertificate(c) == nil {
			return c, nil
		}
	}
	if first == nil {
		return nil, errors.New("no certificate could be loaded")
	}
	return first, nil
}

func loadCerts(path string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		if block, b = pem.Decode(b); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no PEM certificates", path)
	}
	return certs, nil
}

func loadPool(path string) (*x509.CertPool, []*x509.Certificate, error) {
	certs, err := loadCerts(path)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, certs, nil
}

// revocations is the set of revoked certificates from one or more CRLs, keyed by issuer and serial.
type revocations struct {
	revoked    map[string]bool
	nextUpdate time.Time
}

func (r *revocations) has(c *x509.Certificate) bool {
	return r.revoked[string(c.RawIssuer)+"/"+c.SerialNumber.String()]
}

func loadCRL(path string, issuers []*x509.Certificate) func() (*revocations, error) {
	return func() (*revocations, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var ders [][]byte
		for rest := b; ; {
			var block *pem.Block
			if block, rest = pem.Decode(rest); block == nil {
				break
			}
			if block.Type == "X509 CRL" {
				ders = append(ders, block.Bytes)
			}
		}
		if len(ders) == 0 {
			ders = [][]byte{b}
		}
		r := &revocations{revoked: map[string]bool{}}
		for _, der := range ders {
			rl, err := x509.ParseRevocationList(der)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			if !slices.ContainsFunc(issuers, func(ca *x509.Certificate) bool { return rl.CheckSignatureFrom(ca) == nil }) {
				return nil, fmt.Errorf("%s: CRL from %s is not signed by a client_ca certificate", path, rl.Issuer)
			}
			for _, e := range rl.RevokedCertificateEntries {
				r.revoked[string(rl.RawIssuer)+"/"+e.SerialNumber.String()] = true
			}
			if r.nextUpdate.IsZero() || rl.NextUpdate.Before(r.nextUpdate) {
				r.nextUpdate = rl.NextUpdate
			}
		}
		return r, nil
	}
}

// classify turns a handshake error into a short reason for logs and metrics.
// "closed" means the peer went away before a ClientHello, such as a port check.
func classify(err error) string {
	s := err.Error()
	has := func(subs ...string) bool {
		return slices.ContainsFunc(subs, func(sub string) bool { return strings.Contains(s, sub) })
	}
	switch {
	case errors.Is(err, io.EOF):
		return "closed"
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, syscall.ECONNRESET):
		return "reset"
	case has("no key exchange", "no ECDHE curve", "CurveIDs"):
		return "no_shared_group"
	case has("unsupported versions", "protocol version"):
		return "protocol_version"
	case has("no cipher suite"):
		return "no_shared_cipher"
	case has("didn't provide a certificate", "certificate required"):
		return "client_cert_missing"
	case has("first record does not look like a TLS handshake"):
		return "not_tls"
	case has("remote error"):
		return "peer_rejected"
	case has("certificate", "x509"):
		return "bad_certificate"
	}
	return "other"
}
