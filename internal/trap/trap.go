// Package trap runs the fake services. Each one speaks just enough of its
// protocol to keep a visitor talking and records everything they send.
// Nothing a visitor types is ever executed and nothing is ever fetched.
package trap

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/classify"
	"github.com/betulaydurmuss/lurelab/internal/proxyproto"
	"github.com/betulaydurmuss/lurelab/internal/session"
)

// Config is one trap to open.
type Config struct {
	Name    string `json:"name"`
	Service string `json:"service"`
	Addr    string `json:"addr"`
}

// Options bound what any one visitor can make a trap do.
type Options struct {
	// ProxyProtocol accepts a PROXY v1 header as the first line. Enable it
	// only behind a balancer that always sends one.
	ProxyProtocol bool
	Idle          time.Duration
	MaxDuration   time.Duration
	MaxBytes      int
	Hostname      string
	Now           func() time.Time
}

// Defaults keep sessions short and small.
func Defaults() Options {
	return Options{Idle: 30 * time.Second, MaxDuration: 3 * time.Minute, MaxBytes: 64 << 10, Hostname: "web-01", Now: time.Now}
}

// Update tells the sink a session started, changed or ended.
type Update struct {
	Type    string           // start, event, end
	Session *session.Session // live; take a Snapshot to read
}

// Sink receives updates from every trap. It must be safe for concurrent
// use and should return quickly.
type Sink func(Update)

type handler func(c *conn)

var services = map[string]handler{
	"telnet": telnet,
	"ssh":    sshTrap,
	"http":   httpTrap,
	"redis":  redisTrap,
	"ftp":    ftpTrap,
}

// Services lists the protocols a trap can speak.
func Services() []string {
	out := make([]string, 0, len(services))
	for s := range services {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Set is a group of running traps.
type Set struct {
	lns   map[string]net.Listener
	wg    sync.WaitGroup
	conns sync.WaitGroup
}

// Start opens every trap. Listening addresses are the caller's to vet;
// see CheckAddr.
func Start(ctx context.Context, cfgs []Config, opt Options, sink Sink) (*Set, error) {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	s := &Set{lns: map[string]net.Listener{}}
	for _, c := range cfgs {
		h, ok := services[c.Service]
		if !ok {
			s.Close()
			return nil, fmt.Errorf("trap %s: unknown service %q (have %s)", c.Name, c.Service, strings.Join(Services(), ", "))
		}
		ln, err := net.Listen("tcp", c.Addr)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("trap %s: %w", c.Name, err)
		}
		s.lns[c.Name] = ln
		s.wg.Add(1)
		go s.serve(ctx, c, ln, h, opt, sink)
	}
	go func() { <-ctx.Done(); s.Close() }()
	return s, nil
}

// Addrs maps trap names to their listening addresses.
func (s *Set) Addrs() map[string]string {
	out := map[string]string{}
	for n, ln := range s.lns {
		out[n] = ln.Addr().String()
	}
	return out
}

// Close stops accepting and waits for open sessions to end.
func (s *Set) Close() {
	for _, ln := range s.lns {
		_ = ln.Close()
	}
	s.wg.Wait()
	s.conns.Wait()
}

func (s *Set) serve(ctx context.Context, c Config, ln net.Listener, h handler, opt Options, sink Sink) {
	defer s.wg.Done()
	for {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		s.conns.Add(1)
		go func() {
			defer s.conns.Done()
			handle(ctx, c, nc, h, opt, sink)
		}()
	}
}

func handle(ctx context.Context, cfg Config, nc net.Conn, h handler, opt Options, sink Sink) {
	defer func() { _ = nc.Close() }()
	start := opt.Now()
	_ = nc.SetDeadline(start.Add(opt.MaxDuration))
	r := bufio.NewReaderSize(nc, 4096)
	src := remote(nc)
	if opt.ProxyProtocol {
		_ = nc.SetReadDeadline(time.Now().Add(time.Second))
		if ap, err := proxyproto.Read(r); err == nil {
			src = ap
		}
		_ = nc.SetDeadline(start.Add(opt.MaxDuration))
	}
	sess := session.New(cfg.Name, cfg.Service, src.Addr().String(), int(src.Port()), start)
	c := &conn{Conn: nc, r: r, s: sess, opt: opt, sink: sink, ctx: ctx, start: start}
	sink(Update{Type: "start", Session: sess})
	h(c)
	sess.Close(opt.Now())
	sess.SetVerdict(classify.Classify(sess.Snapshot()))
	sink(Update{Type: "end", Session: sess})
}

func remote(nc net.Conn) netip.AddrPort {
	if ta, ok := nc.RemoteAddr().(*net.TCPAddr); ok {
		ap := ta.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// conn is a visitor's connection with limits applied.
type conn struct {
	net.Conn
	r     *bufio.Reader
	s     *session.Session
	opt   Options
	sink  Sink
	ctx   context.Context
	read  int
	start time.Time
}

var errLimit = errors.New("session limit reached")

// line reads one line of at most 2 KB, stripped of control bytes.
func (c *conn) line() (string, error) {
	if c.ctx.Err() != nil {
		return "", c.ctx.Err()
	}
	_ = c.SetReadDeadline(minTime(time.Now().Add(c.opt.Idle), c.deadline()))
	var b []byte
	for {
		ch, err := c.r.ReadByte()
		if err != nil {
			if len(b) > 0 && errors.Is(err, io.EOF) {
				break
			}
			return "", err
		}
		c.read++
		if c.read > c.opt.MaxBytes {
			return "", errLimit
		}
		if ch == '\n' {
			break
		}
		if len(b) < 2048 {
			b = append(b, ch)
		}
	}
	c.s.Count(len(b) + 1)
	return printable(string(b)), nil
}

func (c *conn) deadline() time.Time { return c.start.Add(c.opt.MaxDuration) }

func (c *conn) write(s string) { _, _ = c.Write([]byte(s)) }

func (c *conn) event(e session.Event) {
	if e.At.IsZero() {
		e.At = c.opt.Now().UTC()
	}
	if c.s.Add(e) {
		c.sink(Update{Type: "event", Session: c.s})
	}
}

// printable drops telnet negotiation and other control bytes.
func printable(s string) string {
	var sb strings.Builder
	skip := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case skip > 0:
			skip--
		case ch == 0xff:
			skip = 2
		case ch == '\t' || (ch >= 0x20 && ch < 0x7f):
			sb.WriteByte(ch)
		}
	}
	return strings.TrimSpace(sb.String())
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// CheckAddr refuses a non-loopback listening address unless allowed.
func CheckAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("trap address %q: %w", addr, err)
	}
	if allowRemote || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing to open a trap on %q: traps listen on loopback unless -allow-remote is given", addr)
}

// ParseConfigs reads "name=service@addr" entries, or "service@addr" where
// the service doubles as the name.
func ParseConfigs(specs []string) ([]Config, error) {
	var out []Config
	seen := map[string]bool{}
	for _, spec := range specs {
		spec = strings.TrimSpace(spec)
		if spec == "" {
			continue
		}
		name, rest, hasName := strings.Cut(spec, "=")
		if !hasName {
			rest, name = spec, ""
		}
		svc, addr, ok := strings.Cut(rest, "@")
		if !ok || addr == "" {
			return nil, fmt.Errorf("trap %q: want service@host:port", spec)
		}
		if name == "" {
			name = svc
		}
		if seen[name] {
			return nil, fmt.Errorf("trap name %q used twice", name)
		}
		seen[name] = true
		if _, ok := services[svc]; !ok {
			return nil, fmt.Errorf("trap %q: unknown service %q (have %s)", spec, svc, strings.Join(Services(), ", "))
		}
		out = append(out, Config{Name: name, Service: svc, Addr: addr})
	}
	if len(out) == 0 {
		return nil, errors.New("no traps configured")
	}
	return out, nil
}
