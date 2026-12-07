package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/demo"
	"github.com/betulaydurmuss/lurelab/internal/logging"
	"github.com/betulaydurmuss/lurelab/internal/server"
	"github.com/betulaydurmuss/lurelab/internal/store"
	"github.com/betulaydurmuss/lurelab/internal/trap"
)

// DefaultTraps are high ports on loopback, so no privileges are needed.
const DefaultTraps = "telnet@127.0.0.1:2323,ssh@127.0.0.1:2222,http@127.0.0.1:8080,redis@127.0.0.1:6380,ftp@127.0.0.1:2121"

func init() {
	register(command{"serve", "open the traps and host the panel", serve})
}

func serve(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("serve", stderr, "")
	traps := fs.String("traps", DefaultTraps, "comma-separated [name=]service@host:port")
	allowRemote := fs.Bool("allow-remote", false, "let traps listen on non-loopback addresses")
	proxy := fs.Bool("proxy-protocol", false, "accept a PROXY v1 header (only behind a balancer that always sends one)")
	logPath := fs.String("log", "", "append finished sessions to this JSON-lines file")
	addr := fs.String("addr", "127.0.0.1:8744", "panel listen address")
	listenAny := fs.Bool("listen-any", false, "permit a panel address other than loopback")
	token := fs.String("token", os.Getenv("LURELAB_TOKEN"), "API token (default $LURELAB_TOKEN)")
	demoMode := fs.Bool("demo", false, "open traps on random loopback ports and send scripted visitors at them")
	every := fs.Duration("demo-every", 3*time.Second, "average gap between demo visitors")
	logFormat := fs.String("log-format", "text", "log format: text or json")
	logLevel := fs.String("log-level", "info", "log level")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkPanel(*addr, *listenAny); err != nil {
		return err
	}
	log, err := logging.New(stderr, *logFormat, *logLevel)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	opt := trap.Defaults()
	opt.ProxyProtocol = *proxy
	cfgs := demo.Traps()
	mode := "demo"
	if *demoMode {
		opt = demo.Options()
	} else {
		mode = "live"
		if cfgs, err = trap.ParseConfigs(strings.Split(*traps, ",")); err != nil {
			return err
		}
		for _, c := range cfgs {
			if err := trap.CheckAddr(c.Addr, *allowRemote); err != nil {
				return err
			}
		}
		if *allowRemote {
			fmt.Fprintln(stderr, "lurelab: -allow-remote is set; exposed traps attract real attackers. Run them on an isolated host you control.")
		}
	}

	st, err := store.New(*logPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	if *demoMode {
		if err := demo.History(ctx, st, 180, 48*time.Hour, uint64(time.Now().UnixNano())); err != nil { //nolint:gosec // seed only
			return err
		}
	}
	set, err := trap.Start(ctx, cfgs, opt, st.Sink)
	if err != nil {
		return err
	}
	defer set.Close()
	addrs := set.Addrs()
	for i := range cfgs {
		cfgs[i].Addr = addrs[cfgs[i].Name]
	}
	names := make([]string, 0, len(addrs))
	for n, a := range addrs {
		names = append(names, n+"="+a)
	}
	sort.Strings(names)
	log.Info("traps open", "traps", strings.Join(names, " "), "proxy_protocol", opt.ProxyProtocol)
	if *demoMode {
		go demo.New(addrs, uint64(time.Now().UnixNano())).Run(ctx, *every) //nolint:gosec // seed only
	}

	srv := &http.Server{
		Addr: *addr,
		Handler: server.New(server.Options{Store: st, Log: log, Token: *token,
			Meta: server.Meta{Version: version, Started: time.Now().UTC(), Mode: mode, Traps: cfgs, Proxy: opt.ProxyProtocol, Log: *logPath}}),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	link := panelURL(ln.Addr().String(), *token)
	log.Info("panel", "url", link)
	fmt.Fprintf(stdout, "panel: %s\n", link)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// checkPanel refuses a panel address outside loopback unless allowed.
func checkPanel(addr string, any bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if any || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to serve the panel on %q: use a loopback address or pass -listen-any with -token", addr)
}

func panelURL(addr, token string) string {
	u := url.URL{Scheme: "http", Host: addr, Path: "/"}
	if token != "" {
		u.RawQuery = url.Values{"token": {token}}.Encode()
	}
	return u.String()
}
