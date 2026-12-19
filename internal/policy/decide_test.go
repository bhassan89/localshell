package policy

import (
	"net/netip"
	"strings"
	"testing"
)

const decidePolicy = `version: 1
network_policies:
  github:
    name: github-api
    endpoints:
      - {host: api.github.com, port: 443, tls: skip}
    binaries:
      - path: /usr/bin/gh
  agent:
    endpoints:
      - {host: api.anthropic.com, port: 443, tls: skip}
    binaries:
      - path: /opt/claude/*/bin/claude
  cdn:
    endpoints:
      - {host: "*.cdn.example.com", port: 443, tls: skip}
      - {host: "**.assets.example.com", port: 443, tls: skip}
    binaries:
      - path: /usr/bin/curl
  internal:
    endpoints:
      - {host: "*.corp.example", port: 443, tls: skip, allowed_ips: [10.20.0.0/16]}
      - {host: db.corp.example, port: 5432, protocol: tcp}
      - {host: kube.corp.example, port: 6443, protocol: tcp}
      - {host: "*.kube.example", port: 6443, tls: skip}
    binaries:
      - path: /usr/bin/curl
      - path: /usr/bin/psql
  subnet:
    endpoints:
      - {ports: [8080, 10250], allowed_ips: [192.168.50.0/24]}
    binaries:
      - path: /usr/bin/curl
  pinned:
    endpoints:
      - {host: pinned.example.com, port: 443, tls: skip, allowed_ips: [198.51.100.0/24]}
    binaries:
      - path: /usr/bin/curl
  by_ip:
    endpoints:
      - {host: 203.0.113.9, port: 22, protocol: tcp}
    binaries:
      - path: /usr/bin/ssh
  everything_blocked:
    endpoints:
      - {host: blocked.example.com, port: 443, tls: skip, allowed_ips: [0.0.0.0/0]}
    binaries:
      - path: /usr/bin/curl
  nobody:
    endpoints:
      - {host: nobody.example.com, port: 443, tls: skip}
    binaries: []
`

func chain(paths ...string) []Binary {
	out := make([]Binary, len(paths))
	for i, p := range paths {
		out[i] = Binary{Path: p}
	}
	return out
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestDecide(t *testing.T) {
	p, err := Load([]byte(decidePolicy), Options{})
	if err != nil {
		t.Fatal(err)
	}
	public := ip("140.82.112.6")
	tests := []struct {
		name     string
		conn     Conn
		allow    bool
		rule     string
		code     string
		inReason string
	}{
		{"exact host, listed binary", Conn{chain("/usr/bin/gh"), "api.github.com", public, 443}, true, "github", "", ""},
		{"host case-insensitive", Conn{chain("/usr/bin/gh"), "API.GitHub.com", public, 443}, true, "github", "", ""},
		{"wrong port", Conn{chain("/usr/bin/gh"), "api.github.com", public, 80}, false, "", CodePolicyDenied, "no rule allows api.github.com:80"},
		{"unlisted binary", Conn{chain("/usr/bin/curl", "/bin/zsh"), "api.github.com", public, 443}, false, "github", CodePolicyDenied, "binary '/usr/bin/curl' not allowed in policy 'github-api' (ancestors: [/bin/zsh])"},
		{"ancestor matches", Conn{chain("/usr/bin/git", "/usr/bin/gh"), "api.github.com", public, 443}, true, "github", "", ""},
		{"ancestor glob matches", Conn{chain("/usr/bin/node", "/bin/sh", "/opt/claude/1.2.3/bin/claude"), "api.anthropic.com", public, 443}, true, "agent", "", ""},
		{"glob * stays in one segment", Conn{chain("/opt/claude/a/b/bin/claude"), "api.anthropic.com", public, 443}, false, "agent", CodePolicyDenied, "not allowed"},
		{"unknown host", Conn{chain("/usr/bin/gh"), "evil.example.net", public, 443}, false, "", CodePolicyDenied, "no rule allows"},
		{"no identity", Conn{nil, "api.github.com", public, 443}, false, "", CodePolicyDenied, "identity unknown"},
		{"empty binaries matches nothing", Conn{chain("/usr/bin/curl"), "nobody.example.com", public, 443}, false, "nobody", CodePolicyDenied, "not allowed"},

		{"wildcard one label", Conn{chain("/usr/bin/curl"), "img.cdn.example.com", public, 443}, true, "cdn", "", ""},
		{"wildcard * is one label", Conn{chain("/usr/bin/curl"), "a.b.cdn.example.com", public, 443}, false, "", CodePolicyDenied, "no rule"},
		{"wildcard ** many labels", Conn{chain("/usr/bin/curl"), "a.b.assets.example.com", public, 443}, true, "cdn", "", ""},
		{"wildcard ** needs a label", Conn{chain("/usr/bin/curl"), "assets.example.com", public, 443}, false, "", CodePolicyDenied, "no rule"},
		{"wildcard to private address", Conn{chain("/usr/bin/curl"), "img.cdn.example.com", ip("10.1.2.3"), 443}, false, "cdn", CodeSSRFDenied, "private address"},
		{"wildcard to CGNAT address", Conn{chain("/usr/bin/curl"), "img.cdn.example.com", ip("100.64.0.1"), 443}, false, "cdn", CodeSSRFDenied, "private address"},
		{"wildcard private via allowed_ips", Conn{chain("/usr/bin/curl"), "wiki.corp.example", ip("10.20.3.4"), 443}, true, "internal", "", ""},
		{"wildcard outside allowed_ips", Conn{chain("/usr/bin/curl"), "wiki.corp.example", ip("10.30.3.4"), 443}, false, "internal", CodeSSRFDenied, "not in allowed_ips"},
		{"exact host may reach private", Conn{chain("/usr/bin/psql"), "db.corp.example", ip("10.99.0.5"), 5432}, true, "internal", "", ""},
		{"allowed_ips also limits public", Conn{chain("/usr/bin/curl"), "pinned.example.com", public, 443}, false, "pinned", CodeSSRFDenied, "not in allowed_ips"},
		{"allowed_ips match", Conn{chain("/usr/bin/curl"), "pinned.example.com", ip("198.51.100.20"), 443}, true, "pinned", "", ""},

		{"loopback never", Conn{chain("/usr/bin/psql"), "db.corp.example", ip("127.0.0.1"), 5432}, false, "", CodeSSRFDenied, "loopback"},
		{"ipv6 loopback never", Conn{chain("/usr/bin/psql"), "db.corp.example", ip("::1"), 5432}, false, "", CodeSSRFDenied, "loopback"},
		{"metadata never", Conn{chain("/usr/bin/psql"), "db.corp.example", ip("169.254.169.254"), 5432}, false, "", CodeSSRFDenied, "link-local"},
		{"unspecified never", Conn{chain("/usr/bin/psql"), "db.corp.example", ip("0.0.0.0"), 5432}, false, "", CodeSSRFDenied, "unspecified"},
		{"mapped loopback never", Conn{chain("/usr/bin/psql"), "db.corp.example", ip("::ffff:127.0.0.1"), 5432}, false, "", CodeSSRFDenied, "loopback"},
		{"nat64 metadata never", Conn{chain("/usr/bin/psql"), "db.corp.example", ip("64:ff9b::a9fe:a9fe"), 5432}, false, "", CodeSSRFDenied, "link-local"},
		{"allowed_ips overlapping blocked range blocks all", Conn{chain("/usr/bin/curl"), "blocked.example.com", public, 443}, false, "everything_blocked", CodeSSRFDenied, "blocks every connection"},

		{"control-plane port on exact host", Conn{chain("/usr/bin/curl"), "kube.corp.example", ip("10.0.0.1"), 6443}, false, "internal", CodeSSRFDenied, "control-plane port"},
		{"control-plane port on allowed_ips", Conn{chain("/usr/bin/curl"), "", ip("192.168.50.7"), 10250}, false, "subnet", CodeSSRFDenied, "control-plane port"},
		{"control-plane port on public wildcard is not port-blocked", Conn{chain("/usr/bin/curl"), "api.kube.example", public, 6443}, true, "internal", "", ""},
		{"control-plane port on private wildcard", Conn{chain("/usr/bin/curl"), "api.kube.example", ip("10.0.0.1"), 6443}, false, "internal", CodeSSRFDenied, "private address"},

		{"hostless by IP", Conn{chain("/usr/bin/curl"), "", ip("192.168.50.7"), 8080}, true, "subnet", "", ""},
		{"hostless by name", Conn{chain("/usr/bin/curl"), "printer.lan", ip("192.168.50.7"), 8080}, true, "subnet", "", ""},
		{"hostless outside range", Conn{chain("/usr/bin/curl"), "", ip("192.168.51.7"), 8080}, false, "subnet", CodeSSRFDenied, "not in allowed_ips"},
		{"ip host", Conn{chain("/usr/bin/ssh"), "", ip("203.0.113.9"), 22}, true, "by_ip", "", ""},
		{"ip host given as Host string", Conn{chain("/usr/bin/ssh"), "203.0.113.9", netip.Addr{}, 22}, true, "by_ip", "", ""},
		{"ip host does not match a name", Conn{chain("/usr/bin/ssh"), "host.example.com", ip("203.0.113.9"), 22}, false, "", CodePolicyDenied, "no rule"},

		{"changed executable", Conn{[]Binary{{Path: "/usr/bin/gh", Changed: true}}, "api.github.com", public, 443}, false, "", CodePolicyDenied, "changed since it was first used"},
		{"changed ancestor", Conn{[]Binary{{Path: "/usr/bin/git"}, {Path: "/usr/bin/gh", Changed: true}}, "api.github.com", public, 443}, false, "", CodePolicyDenied, "sha256 mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := p.Decide(tt.conn)
			if d.Allow != tt.allow {
				t.Fatalf("allow = %v, want %v (reason %q)", d.Allow, tt.allow, d.Reason)
			}
			if d.Rule != tt.rule {
				t.Errorf("rule = %q, want %q", d.Rule, tt.rule)
			}
			if !tt.allow && d.Code != tt.code {
				t.Errorf("code = %q, want %q", d.Code, tt.code)
			}
			if !strings.Contains(d.Reason, tt.inReason) {
				t.Errorf("reason %q does not contain %q", d.Reason, tt.inReason)
			}
		})
	}
}

// The most specific endpoint decides the address rules: an exact host with
// allowed_ips is not widened by a hostless rule covering the same port.
func TestDecideHostPrecedence(t *testing.T) {
	p, err := Load([]byte(`version: 1
network_policies:
  any_public:
    endpoints:
      - {port: 443, allowed_ips: [0.0.0.0/1, 128.0.0.0/2]}
    binaries: [{path: /usr/bin/curl}]
  provider:
    endpoints:
      - {host: api.example.com, port: 443, tls: skip, allowed_ips: [198.51.100.0/24]}
    binaries: [{path: /usr/bin/curl}]
`), Options{})
	if err != nil {
		t.Fatal(err)
	}
	// 0.0.0.0/1 overlaps 0.0.0.0/8 and 127/8, so the hostless rule blocks
	// everything; check the hosted endpoint wins regardless.
	d := p.Decide(Conn{chain("/usr/bin/curl"), "api.example.com", ip("198.51.100.9"), 443})
	if !d.Allow || d.Rule != "provider" {
		t.Fatalf("want provider to allow, got %+v", d)
	}
	d = p.Decide(Conn{chain("/usr/bin/curl"), "api.example.com", ip("93.184.216.34"), 443})
	if d.Allow {
		t.Fatalf("hosted endpoint's allowed_ips must apply, got %+v", d)
	}
}

func TestDecideWithoutAddress(t *testing.T) {
	p, err := Load([]byte(decidePolicy), Options{})
	if err != nil {
		t.Fatal(err)
	}
	d := p.Decide(Conn{Binaries: chain("/usr/bin/curl"), Host: "img.cdn.example.com", Port: 443})
	if !d.Allow || d.AddressChecked {
		t.Fatalf("pre-resolution check should allow without address check: %+v", d)
	}
	d = p.Decide(Conn{Binaries: chain("/usr/bin/curl"), Host: "evil.example.net", Port: 443})
	if d.Allow {
		t.Fatal("pre-resolution check must refuse unknown hosts, so they are never resolved")
	}
}

// A resolver that answers a private address for a public name (DNS
// rebinding) is caught by the address check that runs on the resolved IP.
func TestDecideRebinding(t *testing.T) {
	p, err := Load([]byte(decidePolicy), Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := Conn{Binaries: chain("/usr/bin/curl"), Host: "img.cdn.example.com", Port: 443}
	if !p.Decide(c).Allow {
		t.Fatal("name check should pass")
	}
	for _, addr := range []string{"10.0.0.8", "127.0.0.1", "169.254.169.254", "::ffff:192.168.1.1", "fd00::1"} {
		c.IP = ip(addr)
		if d := p.Decide(c); d.Allow || d.Code != CodeSSRFDenied {
			t.Errorf("%s: want ssrf_denied, got %+v", addr, d)
		}
	}
}

func TestNeverAllowedEmbeddedIPv4Forms(t *testing.T) {
	for _, s := range []string{"::7f00:1", "::127.0.0.1", "::169.254.169.254", "2002:7f00:1::1", "2002:a9fe:a9fe::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "::1", "fe80::1"} {
		if !NeverAllowed(netip.MustParseAddr(s)) {
			t.Errorf("%s must never be allowed", s)
		}
	}
	if NeverAllowed(netip.MustParseAddr("2606:4700::1111")) {
		t.Error("public IPv6 must not be blocked")
	}
}
