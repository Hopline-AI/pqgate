package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestConfigErrors(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	tlsBlock := fmt.Sprintf("tls: {certificates: [{cert: %s, key: %s}]}", cert, key)
	for _, c := range []struct{ yaml, want string }{
		{``, "no configuration"},
		{`listeners: []`, "no listeners"},
		{`listners: []`, "field listners not found"},
		{`listeners: [{name: Web, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]`, "lower-case"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}, {name: a, listen: ":2", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]`, "name used twice"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}, {name: b, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]`, "already used"},
		{`{admin: {listen: ":1"}, listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]}`, "already used by admin"},
		{`listeners: [{name: a, listen: "1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]`, "want host:port"},
		{`listeners: [{name: a, listen: ":1", policy: cnsa2, ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]`, "use prefer or require"},
		{`listeners: [{name: a, listen: ":1", handshake_timeout: ten, ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]`, "cannot unmarshal"},
		{`listeners: [{name: a, listen: ":1", idle_timeout: -1s, ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}]}]`, "cannot be negative"},
		{`listeners: [{name: a, listen: ":1", tls: {certificates: []}, routes: [{to: ["tcp://x:1"]}]}]`, "at least one certificate"},
		{`listeners: [{name: a, listen: ":1", tls: {certificates: [{cert: c}]}, routes: [{to: ["tcp://x:1"]}]}]`, "cert and key"},
		{`listeners: [{name: a, listen: ":1", tls: {certificates: [{cert: c, key: k}], client_crl: x}, routes: [{to: ["tcp://x:1"]}]}]`, "client_crl needs client_ca"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `}]`, "no routes"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: []}]}]`, "no backends"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"]}, {to: ["tcp://x:2"]}]}]`, "more than one route without sni"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{sni: [a], to: ["tcp://x:1"]}, {sni: [a], to: ["tcp://x:2"]}]}]`, "routed twice"},
		{`listeners: [{name: a, listen: ":1", routes: [{sni: [a], to: ["tls://x:1"]}]}]`, "sni needs a tls listener"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["ftp://x:1"]}]}]`, "want http://"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x"]}]}]`, "give a port"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["http://x", "tcp://y:1"]}]}]`, "same scheme"},
		{`listeners: [{name: a, listen: ":1", routes: [{to: ["tcp://x:1"]}]}]`, "nothing to protect"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["http://x"], backend_tls: {ca: c}}]}]`, "backend_tls needs https"},
		{`listeners: [{name: a, listen: ":1", routes: [{to: ["tls://x:1"], backend_tls: {cert: c}}]}]`, "cert and key together"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["http://x"], send_proxy: 2}]}]`, "send_proxy is 1 or 2"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["tcp://x:1"], send_proxy: 3}]}]`, "send_proxy is 1 or 2"},
		{`listeners: [{name: a, listen: ":1", ` + tlsBlock + `, routes: [{to: ["http://x"], forward_client_cert: true}]}]`, "forward_client_cert needs"},
	} {
		path := filepath.Join(t.TempDir(), "c.yaml")
		os.WriteFile(path, []byte(c.yaml), 0o600)
		_, err := loadConfig(path)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s\n  got %v, want an error with %q", c.yaml, err, c.want)
		}
	}
}

func TestConfigDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(path, []byte(`
listeners:
  - name: out
    listen: 127.0.0.1:9000
    handshake_timeout: 3s
    routes: [{to: ["https://partner.example"]}]
`), 0o600)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	l := c.Listeners[0]
	if l.Policy != "prefer" || l.MaxConnections != 10000 || l.HandshakeTimeout != 3*time.Second || l.IdleTimeout != time.Hour ||
		c.DrainTimeout != 30*time.Second || c.Log.MaxSizeMB != 100 || c.Log.MaxFiles != 10 {
		t.Errorf("defaults: %+v %+v", c, l)
	}
}

func TestCheck(t *testing.T) {
	p := newPKI(t)
	cert, key := p.issue("gate", "gate.test")
	path := filepath.Join(t.TempDir(), "c.yaml")
	write := func(cert string) {
		os.WriteFile(path, fmt.Appendf(nil, `
listeners:
  - {name: web, listen: ":443", tls: {certificates: [{cert: %s, key: %s}]}, routes: [{sni: [a.test], to: ["http://127.0.0.1:8080"]}]}
`, cert, key), 0o600)
	}
	write(cert)
	out := captureStdout(t, func() {
		if err := check(func() (*config, error) { return loadConfig(path) }); err != nil {
			t.Fatal(err)
		}
	})
	for _, want := range []string{"web  :443  tls  policy prefer", "CN=gate.test", "EXPIRES SOON", "route a.test -> http://127.0.0.1:8080", "configuration OK"} {
		if !strings.Contains(out, want) {
			t.Errorf("check output lacks %q:\n%s", want, out)
		}
	}
	write(cert + ".missing")
	if err := check(func() (*config, error) { return loadConfig(path) }); err == nil || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing certificate: %v", err)
	}
}

func captureStdout(t *testing.T, fn func()) string {
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	w.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestRotator(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "pqgate.log")
	r, err := openRotator(path, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 39) + "\n"
	for range 20 {
		if _, err := r.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	r.Close()
	for _, name := range []string{path, path + ".1", path + ".2"} {
		fi, err := os.Stat(name)
		if err != nil || fi.Size() == 0 || fi.Size() > 100 {
			t.Errorf("%s: %v size %d", name, err, fi.Size())
		}
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Error("kept more than max_files old logs")
	}
}

func TestClassify(t *testing.T) {
	for msg, want := range map[string]string{
		"tls: no key exchanges supported by both client and server":  "no_shared_group",
		"tls: client offered only unsupported versions: [302 301]":   "protocol_version",
		"tls: no cipher suite supported by both client and server":   "no_shared_cipher",
		"tls: client didn't provide a certificate":                   "client_cert_missing",
		"tls: first record does not look like a TLS handshake":       "not_tls",
		"remote error: tls: handshake failure":                       "peer_rejected",
		"tls: failed to verify certificate: x509: unknown authority": "bad_certificate",
		"something else": "other",
	} {
		if got := classify(errors.New(msg)); got != want {
			t.Errorf("%q: %s, want %s", msg, got, want)
		}
	}
	if got := classify(io.EOF); got != "closed" {
		t.Errorf("EOF: %s", got)
	}
	if got := classify(&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}); got != "reset" {
		t.Errorf("reset: %s", got)
	}
	if got := classify(os.ErrDeadlineExceeded); got != "timeout" {
		t.Errorf("deadline: %s", got)
	}
}

func TestDocsExample(t *testing.T) {
	doc, err := os.ReadFile("docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(doc), "```yaml\n")
	example, _, _ := strings.Cut(rest, "```")
	path := filepath.Join(t.TempDir(), "example.yaml")
	os.WriteFile(path, []byte(example), 0o600)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatalf("the example in docs/configuration.md does not load: %v", err)
	}
	if len(c.Listeners) != 3 {
		t.Errorf("example has %d listeners", len(c.Listeners))
	}
}
