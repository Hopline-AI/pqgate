package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"time"

	"go.yaml.in/yaml/v3"
)

type config struct {
	Admin        adminConfig      `yaml:"admin"`
	Log          logConfig        `yaml:"log"`
	DrainTimeout time.Duration    `yaml:"drain_timeout"`
	Listeners    []listenerConfig `yaml:"listeners"`
}

type adminConfig struct {
	Listen string `yaml:"listen"`
}

type logConfig struct {
	File      string `yaml:"file"`
	MaxSizeMB int    `yaml:"max_size_mb"`
	MaxFiles  int    `yaml:"max_files"`
	Access    bool   `yaml:"access"`
}

type listenerConfig struct {
	Name             string        `yaml:"name"`
	Listen           string        `yaml:"listen"`
	Policy           string        `yaml:"policy"`
	ProxyProtocol    bool          `yaml:"proxy_protocol"`
	MaxConnections   int           `yaml:"max_connections"`
	HandshakeTimeout time.Duration `yaml:"handshake_timeout"`
	IdleTimeout      time.Duration `yaml:"idle_timeout"`
	TLS              *listenerTLS  `yaml:"tls"`
	Routes           []routeConfig `yaml:"routes"`
}

type listenerTLS struct {
	Certificates []certConfig `yaml:"certificates"`
	ClientCA     string       `yaml:"client_ca"`
	ClientCRL    string       `yaml:"client_crl"`
}

type certConfig struct {
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

type routeConfig struct {
	SNI               []string   `yaml:"sni"`
	To                []string   `yaml:"to"`
	ForwardClientCert bool       `yaml:"forward_client_cert"`
	SendProxy         int        `yaml:"send_proxy"`
	BackendTLS        backendTLS `yaml:"backend_tls"`
}

type backendTLS struct {
	CA   string `yaml:"ca"`
	Name string `yaml:"name"`
	Cert string `yaml:"cert"`
	Key  string `yaml:"key"`
}

func loadConfig(path string) (*config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c config
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%s: no configuration", path)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.defaults()
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *config) defaults() {
	c.DrainTimeout = cmp.Or(c.DrainTimeout, 30*time.Second)
	c.Log.MaxSizeMB = cmp.Or(c.Log.MaxSizeMB, 100)
	c.Log.MaxFiles = cmp.Or(c.Log.MaxFiles, 10)
	for i := range c.Listeners {
		l := &c.Listeners[i]
		l.Policy = cmp.Or(l.Policy, "prefer")
		l.MaxConnections = cmp.Or(l.MaxConnections, 10000)
		l.HandshakeTimeout = cmp.Or(l.HandshakeTimeout, 10*time.Second)
		l.IdleTimeout = cmp.Or(l.IdleTimeout, time.Hour)
	}
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

func (c *config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if len(c.Listeners) == 0 {
		fail("no listeners")
	}
	if c.Log.MaxSizeMB < 0 || c.Log.MaxFiles < 0 || c.DrainTimeout < 0 {
		fail("log sizes and drain_timeout cannot be negative")
	}
	names := map[string]bool{}
	addrs := map[string]string{}
	if c.Admin.Listen != "" {
		addrs[c.Admin.Listen] = "admin"
	}
	for i, l := range c.Listeners {
		at := fmt.Sprintf("listener %d", i+1)
		if l.Name != "" {
			at = "listener " + l.Name
		}
		switch {
		case !nameRE.MatchString(l.Name):
			fail("%s: name must be lower-case letters, digits, - or _", at)
		case names[l.Name]:
			fail("%s: name used twice", at)
		}
		names[l.Name] = true
		if _, _, err := net.SplitHostPort(l.Listen); err != nil {
			fail("%s: listen %q: want host:port", at, l.Listen)
		} else if prev, ok := addrs[l.Listen]; ok && !isPortZero(l.Listen) {
			fail("%s: listen %s is already used by %s", at, l.Listen, prev)
		}
		addrs[l.Listen] = at
		if _, ok := policies[l.Policy]; !ok {
			fail("%s: policy %q: use prefer or require", at, l.Policy)
		}
		if l.MaxConnections < 0 || l.HandshakeTimeout < 0 || l.IdleTimeout < 0 {
			fail("%s: limits and timeouts cannot be negative", at)
		}
		if t := l.TLS; t != nil {
			if len(t.Certificates) == 0 {
				fail("%s: tls needs at least one certificate", at)
			}
			for _, cc := range t.Certificates {
				if cc.Cert == "" || cc.Key == "" {
					fail("%s: each certificate needs cert and key", at)
				}
			}
			if t.ClientCRL != "" && t.ClientCA == "" {
				fail("%s: client_crl needs client_ca", at)
			}
		}
		if len(l.Routes) == 0 {
			fail("%s: no routes", at)
		}
		defaults, snis := 0, map[string]bool{}
		for j, r := range l.Routes {
			rat := fmt.Sprintf("%s route %d", at, j+1)
			if len(r.SNI) == 0 {
				defaults++
			}
			if len(r.SNI) > 0 && l.TLS == nil {
				fail("%s: sni needs a tls listener", rat)
			}
			for _, s := range r.SNI {
				if snis[s] {
					fail("%s: sni %s is routed twice", rat, s)
				}
				snis[s] = true
			}
			errs = append(errs, r.validate(rat, l)...)
		}
		if defaults > 1 {
			fail("%s: more than one route without sni", at)
		}
	}
	return errors.Join(errs...)
}

func (r routeConfig) validate(at string, l listenerConfig) []error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(at+": "+format, a...)) }
	if len(r.To) == 0 {
		fail("no backends in to")
		return errs
	}
	scheme := ""
	for _, to := range r.To {
		u, err := url.Parse(to)
		if err != nil || u.Host == "" || !slices.Contains([]string{"http", "https", "tcp", "tls"}, u.Scheme) {
			fail("to %q: want http://, https://, tcp:// or tls://host:port", to)
			continue
		}
		if (u.Scheme == "tcp" || u.Scheme == "tls") && u.Port() == "" {
			fail("to %q: give a port", to)
		}
		if scheme != "" && u.Scheme != scheme {
			fail("all backends of a route need the same scheme")
		}
		scheme = u.Scheme
	}
	plain := scheme == "http" || scheme == "tcp"
	httpish := scheme == "http" || scheme == "https"
	if plain && r.BackendTLS != (backendTLS{}) {
		fail("backend_tls needs https:// or tls:// backends")
	}
	if (r.BackendTLS.Cert == "") != (r.BackendTLS.Key == "") {
		fail("backend_tls needs cert and key together")
	}
	if plain && l.TLS == nil {
		fail("nothing to protect: the listener has no tls and the backend is plain %s", scheme)
	}
	if r.SendProxy != 0 && (httpish || r.SendProxy < 1 || r.SendProxy > 2) {
		fail("send_proxy is 1 or 2, for tcp:// or tls:// backends")
	}
	if r.ForwardClientCert && (!httpish || l.TLS == nil || l.TLS.ClientCA == "") {
		fail("forward_client_cert needs http(s) backends and tls.client_ca on the listener")
	}
	return errs
}

func isPortZero(addr string) bool {
	_, p, _ := net.SplitHostPort(addr)
	return p == "0"
}

// quickConfig builds a one-listener configuration from command-line flags.
func quickConfig(listen, cert, key, clientCA, to, toCA, toName, toCert, toKey, policy string) (*config, error) {
	if listen == "" || to == "" {
		return nil, errors.New("give -config, or -listen and -to")
	}
	if (cert == "") != (key == "") {
		return nil, errors.New("give -cert with -key")
	}
	if clientCA != "" && cert == "" {
		return nil, errors.New("-client-ca needs -cert and -key")
	}
	l := listenerConfig{Name: "default", Listen: listen, Policy: policy, Routes: []routeConfig{{
		To: []string{to}, BackendTLS: backendTLS{CA: toCA, Name: toName, Cert: toCert, Key: toKey},
	}}}
	if cert != "" {
		l.TLS = &listenerTLS{Certificates: []certConfig{{Cert: cert, Key: key}}, ClientCA: clientCA}
	}
	c := &config{Listeners: []listenerConfig{l}}
	c.defaults()
	return c, c.validate()
}
