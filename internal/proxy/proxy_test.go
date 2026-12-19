package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bhassan89/localshell/internal/audit"
	"github.com/bhassan89/localshell/internal/identity"
	"github.com/bhassan89/localshell/internal/policy"
)

const testPolicy = `version: 1
network_policies:
  api:
    endpoints:
      - {host: allowed.test.example, port: 8443, tls: skip}
      - {host: "*.wild.test.example", port: 8443, tls: skip}
      - {host: web.test.example, port: 80, tls: skip}
    binaries:
      - path: /usr/bin/curl
`

type fakeID struct{ chain []identity.Process }

func (f fakeID) Lookup(netip.AddrPort, netip.AddrPort) ([]identity.Process, error) {
	if f.chain == nil {
		return nil, errors.New("no process")
	}
	return f.chain, nil
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) records(t *testing.T) []audit.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []audit.Record
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if l == "" {
			continue
		}
		var r audit.Record
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("bad audit line %q: %v", l, err)
		}
		out = append(out, r)
	}
	return out
}

type env struct {
	p       *Proxy
	log     *syncBuf
	lookups atomic.Int32
	backend string
	state   *State
}

// publicIP stands in for a real address; the test dialer sends it to the
// local backend. The address checks still see a public address: loopback is
// never allowed by policy, so tests cannot simply point rules at 127.0.0.1.
var publicIP = netip.MustParseAddr("203.0.113.10")

func newEnv(t *testing.T, chain ...string) *env {
	t.Helper()
	pol, err := policy.Load([]byte(testPolicy), policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(line, "GET ") {
					req, _ := http.ReadRequest(bufio.NewReader(io.MultiReader(strings.NewReader(line), br)))
					body := "hello from backend, path " + req.URL.Path + ", host " + req.Host
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
					return
				}
				fmt.Fprintf(c, "echo: %s", line)
			}()
		}
	}()

	e := &env{log: &syncBuf{}, backend: ln.Addr().String()}
	id := fakeID{}
	for i, c := range chain {
		id.chain = append(id.chain, identity.Process{PID: 100 + i, Exe: c})
	}
	e.state = NewState(pol)
	p := New(Config{State: e.state, Identity: id, Audit: audit.New(e.log)})
	p.resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
		e.lookups.Add(1)
		switch host {
		case "allowed.test.example", "web.test.example", "ok.wild.test.example":
			return []netip.Addr{publicIP}, nil
		case "rebind.wild.test.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		case "mixed.wild.test.example":
			return []netip.Addr{publicIP, netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("no such host")
	}
	p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if netip.MustParseAddrPort(addr).Addr() != publicIP {
			return nil, fmt.Errorf("test dialer refuses %s", addr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, e.backend)
	}
	if err := p.Listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	e.p = p
	return e
}

func (e *env) dialProxy(t *testing.T) net.Conn {
	c, err := net.Dial("tcp", e.p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { c.Close() })
	return c
}

func (e *env) connect(t *testing.T, target string) (*http.Response, net.Conn, *bufio.Reader) {
	c := e.dialProxy(t)
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	return resp, c, br
}

func TestConnectAllowedRelays(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl", "/bin/sh")
	resp, c, br := e.connect(t, "allowed.test.example:8443")
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	fmt.Fprintf(c, "ping\n")
	line, err := br.ReadString('\n')
	if err != nil || line != "echo: ping\n" {
		t.Fatalf("relay got %q %v", line, err)
	}
	recs := e.log.records(t)
	if len(recs) != 1 || recs[0].Decision != "allow" || recs[0].Rule != "api" || recs[0].IP != publicIP.String() ||
		recs[0].Binary != "/usr/bin/curl" || len(recs[0].Ancestors) != 1 || recs[0].PolicyGeneration != 1 {
		t.Fatalf("audit %+v", recs)
	}
}

func TestConnectDenied(t *testing.T) {
	e := newEnv(t, "/usr/bin/wget")
	resp, _, _ := e.connect(t, "allowed.test.example:8443")
	if resp.StatusCode != 403 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var body errorBody
	json.NewDecoder(resp.Body).Decode(&body)
	if body.Error != "policy_denied" || body.Detail != "CONNECT allowed.test.example:8443 not permitted by policy" ||
		!strings.Contains(body.Reason, "binary '/usr/bin/wget' not allowed") {
		t.Fatalf("body %+v", body)
	}
	recs := e.log.records(t)
	if len(recs) != 1 || recs[0].Decision != "deny" || recs[0].Code != "policy_denied" || recs[0].Binary != "/usr/bin/wget" {
		t.Fatalf("audit %+v", recs)
	}
	if e.lookups.Load() != 0 {
		t.Fatal("a denied name must not be resolved")
	}
}

func TestUnknownHostNotResolved(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	resp, _, _ := e.connect(t, "exfil-data-here.attacker.example:443")
	if resp.StatusCode != 403 || e.lookups.Load() != 0 {
		t.Fatalf("status %d lookups %d", resp.StatusCode, e.lookups.Load())
	}
}

func TestUnidentifiedProcessDenied(t *testing.T) {
	e := newEnv(t)
	resp, _, _ := e.connect(t, "allowed.test.example:8443")
	if resp.StatusCode != 403 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if r := e.log.records(t); len(r) != 1 || !strings.Contains(r[0].Reason, "cannot identify") {
		t.Fatalf("audit %+v", r)
	}
}

func TestRebindingDenied(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	for _, host := range []string{"rebind.wild.test.example", "mixed.wild.test.example"} {
		resp, _, _ := e.connect(t, host+":8443")
		var body errorBody
		json.NewDecoder(resp.Body).Decode(&body)
		if resp.StatusCode != 403 || body.Error != "ssrf_denied" {
			t.Fatalf("%s: status %d body %+v", host, resp.StatusCode, body)
		}
	}
	if resp, _, _ := e.connect(t, "ok.wild.test.example:8443"); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestLiteralLoopbackDenied(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	for _, target := range []string{"127.0.0.1:8443", "[::1]:8443", "169.254.169.254:80"} {
		if resp, _, _ := e.connect(t, target); resp.StatusCode != 403 {
			t.Fatalf("%s: status %d", target, resp.StatusCode)
		}
	}
}

func TestUpstreamUnreachable(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	e.p.dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") }
	if resp, _, _ := e.connect(t, "allowed.test.example:8443"); resp.StatusCode != 502 {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestPlainHTTP(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	c := e.dialProxy(t)
	fmt.Fprintf(c, "GET http://web.test.example/some/path HTTP/1.1\r\nHost: web.test.example\r\nProxy-Authorization: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "hello from backend, path /some/path, host web.test.example" {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	c = e.dialProxy(t)
	fmt.Fprintf(c, "GET http://other.test.example/ HTTP/1.1\r\nHost: other.test.example\r\n\r\n")
	resp, err = http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("%v %v", resp, err)
	}
}

func socksConnect(t *testing.T, c net.Conn, host string, port int) byte {
	c.Write([]byte{5, 1, 0})
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != 0 {
		t.Fatalf("greeting %v %v", r, err)
	}
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	c.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	return rep[1]
}

func TestSOCKS5(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	c := e.dialProxy(t)
	if code := socksConnect(t, c, "allowed.test.example", 8443); code != socksOK {
		t.Fatalf("reply %d", code)
	}
	fmt.Fprintf(c, "over socks\n")
	if line, _ := bufio.NewReader(c).ReadString('\n'); line != "echo: over socks\n" {
		t.Fatalf("got %q", line)
	}
	c = e.dialProxy(t)
	if code := socksConnect(t, c, "denied.test.example", 8443); code != socksNotAllowed {
		t.Fatalf("reply %d, want %d", code, socksNotAllowed)
	}
	recs := e.log.records(t)
	if len(recs) != 2 || recs[0].Proxy != "socks5" || recs[1].Decision != "deny" {
		t.Fatalf("audit %+v", recs)
	}
}

func TestPolicySwap(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	next, err := policy.Load([]byte("version: 1\n"), policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if gen := e.state.Swap(next); gen != 2 {
		t.Fatalf("generation %d", gen)
	}
	if resp, _, _ := e.connect(t, "allowed.test.example:8443"); resp.StatusCode != 403 {
		t.Fatalf("status %d after swapping in deny-all", resp.StatusCode)
	}
	if r := e.log.records(t); r[0].PolicyGeneration != 2 {
		t.Fatalf("generation in audit %d", r[0].PolicyGeneration)
	}
}

func TestBadRequests(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	for _, target := range []string{"no-port.example", "bad_host!.example:443", "x.example:99999"} {
		if resp, _, _ := e.connect(t, target); resp.StatusCode != 400 {
			t.Errorf("%q: status %d", target, resp.StatusCode)
		}
	}
}

// RFC 7230: for an absolute-form request the Host header is ignored; the
// upstream must see the host that policy checked.
func TestPlainHTTPHostHeaderCannotDifferFromTarget(t *testing.T) {
	e := newEnv(t, "/usr/bin/curl")
	c := e.dialProxy(t)
	fmt.Fprint(c, "GET http://web.test.example/x HTTP/1.1\r\nHost: evil.example\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.HasSuffix(string(b), "host web.test.example") {
		t.Fatalf("status %d body %q", resp.StatusCode, b)
	}
}

func TestNumericHostnamesRejected(t *testing.T) {
	for _, h := range []string{"2130706433", "0x7f.1", "127.1", "0177.0.0.1", "a.b.123", "a.0x7f"} {
		if got, err := cleanHostname(h); err == nil {
			t.Errorf("cleanHostname(%q) = %q, want error", h, got)
		}
	}
	for _, h := range []string{"example.com", "a.b1", "1password.com", "x.test.example."} {
		if _, err := cleanHostname(h); err != nil {
			t.Errorf("cleanHostname(%q): %v", h, err)
		}
	}
}
