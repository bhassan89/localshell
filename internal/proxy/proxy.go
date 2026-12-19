// Package proxy is the only way out of the sandbox: a local HTTP CONNECT,
// plain HTTP and SOCKS5 proxy on one loopback port. For each connection it
// identifies the calling process, applies the policy, resolves the name
// itself, checks every resolved address and connects to a vetted address.
// It never terminates TLS.
package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhassan89/localshell/internal/audit"
	"github.com/bhassan89/localshell/internal/identity"
	"github.com/bhassan89/localshell/internal/pin"
	"github.com/bhassan89/localshell/internal/policy"
)

// Identifier maps a proxy connection to the calling process chain.
type Identifier interface {
	Lookup(client, server netip.AddrPort) ([]identity.Process, error)
}

// State holds the live policy and its generation. Reloads swap it.
type State struct {
	cur atomic.Pointer[snapshot]
}

type snapshot struct {
	p   *policy.Policy
	gen int
}

func NewState(p *policy.Policy) *State {
	s := &State{}
	s.cur.Store(&snapshot{p: p, gen: 1})
	return s
}

// Get returns the current policy and generation.
func (s *State) Get() (*policy.Policy, int) {
	c := s.cur.Load()
	return c.p, c.gen
}

// Swap installs a new policy and returns its generation.
func (s *State) Swap(p *policy.Policy) int {
	for {
		old := s.cur.Load()
		next := &snapshot{p: p, gen: old.gen + 1}
		if s.cur.CompareAndSwap(old, next) {
			return next.gen
		}
	}
}

type Config struct {
	State    *State
	Identity Identifier
	Pins     *pin.Store
	Audit    *audit.Logger
	// Denied is called with a one-line summary of each denial.
	Denied func(msg string)
}

type Proxy struct {
	cfg Config
	ln  net.Listener

	// resolve and dial are replaced only by this package's tests, to reach
	// local test servers without loosening the address checks.
	resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

const (
	handshakeTimeout = 30 * time.Second
	dialTimeout      = 15 * time.Second
)

func New(cfg Config) *Proxy {
	d := &net.Dialer{Timeout: dialTimeout}
	return &Proxy{
		cfg: cfg,
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial:  d.DialContext,
		conns: map[net.Conn]struct{}{},
	}
}

// Listen binds a random loopback port and serves in the background.
func (p *Proxy) Listen() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.ln = ln
	p.wg.Add(1)
	go p.serve()
	return nil
}

// Addr is the proxy's address.
func (p *Proxy) Addr() netip.AddrPort {
	return p.ln.Addr().(*net.TCPAddr).AddrPort()
}

// Close stops accepting and closes every open connection.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	err := p.ln.Close()
	p.wg.Wait()
	return err
}

func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		c.Close()
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
	c.Close()
}

func (p *Proxy) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.track(c) {
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer p.untrack(c)
			p.handle(c)
		}()
	}
}

func (p *Proxy) handle(c net.Conn) {
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.handleSOCKS(c, br)
		return
	}
	p.handleHTTP(c, br)
}

// request is one connection attempt through the proxy.
type request struct {
	client, server netip.AddrPort
	host           string // hostname, empty for an IP literal
	ip             netip.Addr
	port           int
	kind           string // connect, http, socks5
}

// failure says why a request was not connected.
type failure struct {
	code   string // policy_denied, ssrf_denied, upstream_unreachable
	detail string
	reason string
}

func (r request) dest() string {
	if r.host != "" {
		return net.JoinHostPort(r.host, strconv.Itoa(r.port))
	}
	return netip.AddrPortFrom(r.ip, uint16(r.port)).String()
}

// connect authorises a request and returns a connection to a vetted address.
func (p *Proxy) connect(r request) (net.Conn, *failure) {
	pol, gen := p.cfg.State.Get()
	rec := audit.Record{Event: "connection", Host: r.host, Port: r.port, Proxy: r.kind, PolicyGeneration: gen}
	if r.ip.IsValid() {
		rec.IP = r.ip.String()
	}
	deny := func(code, reason string) (net.Conn, *failure) {
		rec.Decision, rec.Code, rec.Reason = "deny", code, reason
		p.cfg.Audit.Log(rec)
		if p.cfg.Denied != nil {
			who := rec.Binary
			if who == "" {
				who = "unknown process"
			}
			p.cfg.Denied(fmt.Sprintf("denied %s -> %s: %s", who, r.dest(), reason))
		}
		return nil, &failure{code: code, detail: fmt.Sprintf("%s %s not permitted by policy", strings.ToUpper(r.kind), r.dest()), reason: reason}
	}

	procs, err := p.cfg.Identity.Lookup(r.client, r.server)
	if err != nil {
		return deny(policy.CodePolicyDenied, "cannot identify the calling process: "+err.Error())
	}
	chain := make([]policy.Binary, len(procs))
	for i, pr := range procs {
		chain[i] = policy.Binary{Path: pr.Exe}
		if p.cfg.Pins != nil {
			changed, _, _ := p.cfg.Pins.Check(pr.Exe)
			chain[i].Changed = changed
		}
		if i > 0 {
			rec.Ancestors = append(rec.Ancestors, pr.Exe)
		}
	}
	rec.Binary, rec.PID = procs[0].Exe, procs[0].PID

	conn := policy.Conn{Binaries: chain, Host: r.host, Port: r.port}
	if r.host == "" {
		conn.IP = r.ip
	}
	// Check before resolving, so names no rule allows are never looked up.
	d := pol.Decide(conn)
	rec.Rule = d.Rule
	if !d.Allow {
		return deny(d.Code, d.Reason)
	}

	ips := []netip.Addr{r.ip}
	if r.host != "" {
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		ips, err = p.resolve(ctx, r.host)
		cancel()
		if err != nil || len(ips) == 0 {
			rec.Decision, rec.Code, rec.Reason = "error", "upstream_unreachable", fmt.Sprintf("resolving %s failed: %v", r.host, err)
			p.cfg.Audit.Log(rec)
			return nil, &failure{code: "upstream_unreachable", detail: fmt.Sprintf("connection to %s failed", r.dest())}
		}
		// Every resolved address must pass; the connection goes to one of
		// these addresses, never to a second lookup's answer.
		for _, ip := range ips {
			conn.IP = ip
			if d = pol.Decide(conn); !d.Allow {
				rec.IP, rec.Rule = ip.String(), d.Rule
				return deny(d.Code, d.Reason)
			}
		}
	}

	var lastErr error
	for _, ip := range ips {
		ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
		up, err := p.dial(ctx, "tcp", netip.AddrPortFrom(ip, uint16(r.port)).String())
		cancel()
		if err == nil {
			rec.Decision, rec.IP, rec.Rule, rec.Reason = "allow", ip.String(), d.Rule, d.Reason
			p.cfg.Audit.Log(rec)
			return up, nil
		}
		lastErr = err
	}
	rec.Decision, rec.Code, rec.Reason = "error", "upstream_unreachable", fmt.Sprintf("connect failed: %v", lastErr)
	p.cfg.Audit.Log(rec)
	return nil, &failure{code: "upstream_unreachable", detail: fmt.Sprintf("connection to %s failed", r.dest())}
}

func (p *Proxy) newRequest(c net.Conn, hostport, defaultPort, kind string) (request, error) {
	r := request{
		client: c.RemoteAddr().(*net.TCPAddr).AddrPort(),
		server: c.LocalAddr().(*net.TCPAddr).AddrPort(),
		kind:   kind,
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		if defaultPort == "" {
			return r, fmt.Errorf("missing port in %q", hostport)
		}
		host, port = strings.Trim(hostport, "[]"), defaultPort
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return r, fmt.Errorf("bad port in %q", hostport)
	}
	r.port = n
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return r, fmt.Errorf("zoned address %q", host)
		}
		r.ip = policy.NormalizeAddr(ip)
		return r, nil
	}
	h, err := cleanHostname(host)
	if err != nil {
		return r, err
	}
	r.host = h
	return r, nil
}

func cleanHostname(h string) (string, error) {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("invalid host %q", h)
	}
	labels := strings.Split(h, ".")
	// A numeric last label is never a real TLD; it is an IPv4 spelling such
	// as 2130706433, 127.1 or 0x7f.1 that resolvers may expand.
	if last := labels[len(labels)-1]; last != "" && strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
		return "", fmt.Errorf("invalid host %q", h)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return "", fmt.Errorf("invalid host %q", h)
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("invalid host %q", h)
			}
		}
	}
	return h, nil
}

func (p *Proxy) handleHTTP(c net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		r, err := p.newRequest(c, req.Host, "", "connect")
		if err != nil {
			writeJSON(c, http.StatusBadRequest, failure{code: "bad_request", detail: err.Error()})
			return
		}
		up, f := p.connect(r)
		if f != nil {
			writeFailure(c, f)
			return
		}
		defer up.Close()
		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			return
		}
		c.SetDeadline(time.Time{})
		relay(c, br, up)
		return
	}

	if req.URL.Scheme != "http" || req.URL.Host == "" {
		writeJSON(c, http.StatusBadRequest, failure{code: "bad_request", detail: "only absolute http:// URLs can be proxied without CONNECT"})
		return
	}
	r, err := p.newRequest(c, req.URL.Host, "80", "http")
	if err != nil {
		writeJSON(c, http.StatusBadRequest, failure{code: "bad_request", detail: err.Error()})
		return
	}
	up, f := p.connect(r)
	if f != nil {
		writeFailure(c, f)
		return
	}
	defer up.Close()
	c.SetDeadline(time.Time{})
	for k := range req.Header {
		if strings.HasPrefix(strings.ToLower(k), "proxy-") {
			req.Header.Del(k)
		}
	}
	req.Header.Set("Connection", "close")
	req.Close = true
	req.RequestURI = ""
	if err := req.Write(up); err != nil {
		return
	}
	io.Copy(c, up)
}

// relay copies both ways until both sides are done.
func relay(client net.Conn, fromClient io.Reader, up net.Conn) {
	done := make(chan struct{})
	go func() {
		io.Copy(up, fromClient)
		closeWrite(up)
		close(done)
	}()
	io.Copy(client, up)
	closeWrite(client)
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		return
	}
	c.Close()
}

type errorBody struct {
	Error  string `json:"error"`
	Detail string `json:"detail"`
	Reason string `json:"reason,omitempty"`
}

func writeFailure(c net.Conn, f *failure) {
	status := http.StatusForbidden
	if f.code == "upstream_unreachable" {
		status = http.StatusBadGateway
	}
	writeJSON(c, status, *f)
}

func writeJSON(c net.Conn, status int, f failure) {
	body, _ := json.Marshal(errorBody{Error: f.code, Detail: f.detail, Reason: f.reason})
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}
