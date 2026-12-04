// Command pqgate puts post-quantum TLS in front of, or behind, software that cannot be upgraded.
package main

import (
	"context"
	"crypto/fips140"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const version = "0.2.1"

const usage = `pqgate adds post-quantum TLS to software that cannot be upgraded.

Usage:
  pqgate run -config FILE              run from a configuration file
  pqgate run -listen ADDR -to URL ...  run one listener from flags (see pqgate run -h)
  pqgate check -config FILE            validate a configuration and its certificates
  pqgate report [-format text|json|html] [FILE ...]
                                       summarise logs: post-quantum share, who would break under require
  pqgate service install -config FILE  install as a Windows service
  pqgate service uninstall             remove the Windows service
  pqgate version
`

func main() {
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "run":
		os.Exit(cmdRun(args))
	case "check":
		os.Exit(cmdCheck(args))
	case "report":
		os.Exit(runReport(args, os.Stdin, os.Stdout, os.Stderr))
	case "service":
		os.Exit(cmdService(args))
	case "version":
		fmt.Println(versionLine())
	case "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "pqgate: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
}

func versionLine() string {
	return fmt.Sprintf("pqgate %s %s fips140=%v", version, runtime.Version(), fips140.Enabled())
}

// configFlags registers -config and the one-listener flags, and returns a loader for whichever was given.
func configFlags(fs *flag.FlagSet) func() (string, func() (*config, error), error) {
	path := fs.String("config", "", "configuration file (YAML)")
	listen := fs.String("listen", "", "address to accept connections on, e.g. :443")
	cert := fs.String("cert", "", "certificate chain (PEM) for the listener; without it the listener takes plain TCP")
	key := fs.String("key", "", "private key (PEM) for -cert")
	clientCA := fs.String("client-ca", "", "require client certificates signed by this CA (PEM)")
	to := fs.String("to", "", "backend: http://, https://, tcp:// or tls://host:port")
	toCA := fs.String("to-ca", "", "CA (PEM) for the backend's certificate (default: system roots)")
	toName := fs.String("to-name", "", "name to verify in the backend's certificate (default: the -to host)")
	toCert := fs.String("to-cert", "", "client certificate (PEM) to present to the backend")
	toKey := fs.String("to-key", "", "private key (PEM) for -to-cert")
	pol := fs.String("policy", "prefer", "prefer: post-quantum first, classical ECDHE allowed and logged\nrequire: post-quantum key exchange and TLS 1.3 only")
	return func() (string, func() (*config, error), error) {
		if *path != "" {
			if *listen != "" || *to != "" {
				return "", nil, errors.New("give -config or -listen/-to, not both")
			}
			abs, err := filepath.Abs(*path)
			if err != nil {
				return "", nil, err
			}
			return abs, func() (*config, error) { return loadConfig(abs) }, nil
		}
		load := func() (*config, error) {
			return quickConfig(*listen, *cert, *key, *clientCA, *to, *toCA, *toName, *toCert, *toKey, *pol)
		}
		_, err := load()
		return "", load, err
	}
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	parse := configFlags(fs)
	showVersion := fs.Bool("version", false, "print the version and exit")
	fs.Parse(args)
	if *showVersion {
		fmt.Println(versionLine())
		return 0
	}
	path, load, err := parse()
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqgate:", err)
		return 2
	}
	if isService() {
		if err := runService(path); err != nil {
			fmt.Fprintln(os.Stderr, "pqgate:", err)
			return 1
		}
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reload := make(chan struct{}, 1)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			select {
			case reload <- struct{}{}:
			default:
			}
		}
	}()
	if err := serve(ctx, load, reload); err != nil {
		fmt.Fprintln(os.Stderr, "pqgate:", err)
		return 1
	}
	return 0
}

// run serves a configuration file until ctx is done; the Windows service calls it.
func run(ctx context.Context, configPath string, reload <-chan struct{}) error {
	return serve(ctx, func() (*config, error) { return loadConfig(configPath) }, reload)
}

func serve(ctx context.Context, load func() (*config, error), reload <-chan struct{}) error {
	cfg, err := load()
	if err != nil {
		return err
	}
	log, closer, err := newLogger(cfg.Log)
	if err != nil {
		return err
	}
	defer closer.Close()
	log.Info("starting", "version", version)
	return newServer(log, load).run(ctx, cfg, reload)
}

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	parse := configFlags(fs)
	fs.Parse(args)
	_, load, err := parse()
	if err == nil {
		err = check(load)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqgate:", err)
		return 1
	}
	return 0
}

// check loads the configuration and every file it names, without binding any port, and prints a summary.
func check(load func() (*config, error)) error {
	cfg, err := load()
	if err != nil {
		return err
	}
	s := newServer(discardLogger(), load)
	for _, lc := range cfg.Listeners {
		l, err := s.buildListener(lc)
		if err != nil {
			return fmt.Errorf("listener %s: %w", lc.Name, err)
		}
		mode := "plain"
		if l.in != nil {
			mode = "tls"
		}
		fmt.Printf("%s  %s  %s  policy %s\n", lc.Name, lc.Listen, mode, lc.Policy)
		for _, f := range l.certs {
			c, _ := f.peek()
			warn := ""
			if time.Until(c.Leaf.NotAfter) < 30*24*time.Hour {
				warn = "  EXPIRES SOON"
			}
			fmt.Printf("  certificate %s  %s  expires %s%s\n", f.paths[0], c.Leaf.Subject, c.Leaf.NotAfter.Format(time.DateOnly), warn)
		}
		for _, rc := range lc.Routes {
			sni := "default"
			if len(rc.SNI) > 0 {
				sni = strings.Join(rc.SNI, ",")
			}
			fmt.Printf("  route %s -> %s\n", sni, strings.Join(rc.To, ", "))
		}
	}
	fmt.Println("configuration OK")
	return nil
}

func cmdService(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, "usage: pqgate service install -config FILE | pqgate service uninstall\n")
		return 2
	}
	var err error
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("service install", flag.ExitOnError)
		path := fs.String("config", "", "configuration file (YAML)")
		fs.Parse(args[1:])
		var abs string
		if *path == "" {
			err = errors.New("give -config")
		} else if abs, err = filepath.Abs(*path); err == nil {
			if err = check(func() (*config, error) { return loadConfig(abs) }); err == nil {
				err = installService(abs)
			}
		}
	case "uninstall":
		err = uninstallService()
	default:
		err = fmt.Errorf("unknown service command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqgate:", err)
		return 1
	}
	return 0
}
