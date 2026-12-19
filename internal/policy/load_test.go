package policy

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtures = "../../testdata/policies"

// header reads a "# key: value" first line from a fixture.
func header(t *testing.T, data []byte, key string) string {
	t.Helper()
	line, _, _ := bufio.NewReader(bytes.NewReader(data)).ReadLine()
	v, ok := strings.CutPrefix(string(line), "# "+key+": ")
	if !ok {
		t.Fatalf("fixture has no %q header", key)
	}
	return v
}

func readFixtures(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(fixtures, dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures in %s: %v", dir, err)
	}
	out := map[string][]byte{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSuffix(filepath.Base(f), ".yaml")] = b
	}
	return out
}

func TestGoodPolicies(t *testing.T) {
	for name, data := range readFixtures(t, "good") {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(data, Options{}); err != nil {
				t.Fatalf("want valid, got %v", err)
			}
		})
	}
}

func TestBadPolicies(t *testing.T) {
	for name, data := range readFixtures(t, "bad") {
		t.Run(name, func(t *testing.T) {
			want := header(t, data, "want")
			for _, opts := range []Options{{}, {L4Only: true}} {
				_, err := Load(data, opts)
				if err == nil {
					if name == "middleware-without-l4" && opts.L4Only {
						continue // --l4-only accepts it by dropping endpoints
					}
					t.Fatalf("l4only=%v: want error containing %q, got none", opts.L4Only, want)
				}
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("l4only=%v: want error containing %q, got:\n%v", opts.L4Only, want, err)
				}
			}
		})
	}
}

func TestOversizePolicy(t *testing.T) {
	data := append([]byte("version: 1\n# "), bytes.Repeat([]byte("x"), MaxPolicyBytes)...)
	_, err := Load(data, Options{})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("want size error, got %v", err)
	}
}

// Every field localshell cannot enforce is refused by default, and with
// --l4-only the endpoint that uses it is dropped while the others stay.
func TestUnsupportedFields(t *testing.T) {
	for name, data := range readFixtures(t, "unsupported") {
		t.Run(name, func(t *testing.T) {
			field := header(t, data, "field")
			_, err := Load(data, Options{})
			if err == nil {
				t.Fatal("want refusal without --l4-only")
			}
			msg := err.Error()
			if !strings.Contains(msg, field) || !strings.Contains(msg, "not supported") || !strings.Contains(msg, UnsupportedMessage) {
				t.Fatalf("error should name %q and explain why:\n%s", field, msg)
			}

			p, err := Load(data, Options{L4Only: true})
			if err != nil {
				t.Fatalf("--l4-only: %v", err)
			}
			if len(p.Dropped) == 0 {
				t.Fatal("--l4-only should report a dropped endpoint")
			}
			for _, d := range p.Dropped {
				if !strings.Contains(strings.Join(d.Fields, ","), field) {
					t.Errorf("dropped %s for %v, want %q", d.Dest, d.Fields, field)
				}
			}
			if len(p.Rules) != 1 || len(p.Rules[0].Endpoints) != 1 || p.Rules[0].Endpoints[0].Host != "keep.example.com" {
				t.Fatalf("only keep.example.com should remain, got %+v", p.Rules)
			}
			var warned bool
			for _, w := range p.Warnings {
				warned = warned || strings.Contains(w, "dropped by --l4-only")
			}
			if !warned {
				t.Error("no warning for the dropped endpoint")
			}
		})
	}
}

func TestFilesystemDefaults(t *testing.T) {
	tests := []struct {
		name        string
		yaml        string
		wantWorkdir bool
		wantRW      []string
		wantRO      []string
	}{
		{"section omitted", "version: 1\n", true, []string{"/work"}, nil},
		{"section present", "version: 1\nfilesystem_policy:\n  read_only: [/usr]\n", false, nil, []string{"/usr"}},
		{"explicit true", "version: 1\nfilesystem_policy:\n  include_workdir: true\n", true, []string{"/work"}, nil},
		{"trailing slash and dot cleaned", "version: 1\nfilesystem_policy:\n  read_write: [/tmp/, /tmp/./x]\n", false, []string{"/tmp", "/tmp/x"}, nil},
		{
			"baseline with a network rule", "version: 1\nfilesystem_policy:\n  read_only: [/tmp]\nnetwork_policies:\n  r:\n    endpoints: [{host: a.example.com, port: 443, tls: skip}]\n    binaries: [{path: /usr/bin/curl}]\n",
			false, []string{"/dev/null"}, []string{"/tmp", "/usr", "/lib", "/etc", "/app", "/var/log", "/proc", "/dev/urandom"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := Load([]byte(tt.yaml), Options{})
			if err != nil {
				t.Fatal(err)
			}
			if p.Filesystem.IncludeWorkdir != tt.wantWorkdir {
				t.Errorf("include_workdir = %v, want %v", p.Filesystem.IncludeWorkdir, tt.wantWorkdir)
			}
			fs := p.Effective("/work")
			if strings.Join(fs.ReadWrite, " ") != strings.Join(tt.wantRW, " ") {
				t.Errorf("read_write = %v, want %v", fs.ReadWrite, tt.wantRW)
			}
			if strings.Join(fs.ReadOnly, " ") != strings.Join(tt.wantRO, " ") {
				t.Errorf("read_only = %v, want %v", fs.ReadOnly, tt.wantRO)
			}
		})
	}
}

func TestBaselineKeepsListedAccess(t *testing.T) {
	// "a baseline read-write path that you list as read-only stays read-only"
	p, err := Load([]byte("version: 1\nfilesystem_policy:\n  read_only: [/tmp]\nnetwork_policies:\n  r:\n    endpoints: [{host: a.example.com, port: 443, tls: skip}]\n    binaries: [{path: /usr/bin/curl}]\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Effective("").ReadWrite {
		if s == "/tmp" {
			t.Fatal("/tmp was listed read-only and must not become read-write")
		}
	}
}

func TestEndpointNormalisation(t *testing.T) {
	p, err := Load([]byte(`version: 1
network_policies:
  r:
    endpoints:
      - {host: API.Example.COM, ports: [8443, 443, 443], tls: skip}
      - {host: "::ffff:203.0.113.7", port: 22, protocol: tcp}
      - {port: 5432, allowed_ips: [10.20.1.0/16, 192.0.2.1]}
    binaries: [{path: /usr/bin/curl}]
`), Options{})
	if err != nil {
		t.Fatal(err)
	}
	eps := p.Rules[0].Endpoints
	if eps[0].Host != "api.example.com" || eps[0].Dest() != "api.example.com:{443,8443}" || eps[0].Kind != HostExact {
		t.Errorf("endpoint 0: %+v", eps[0])
	}
	if eps[1].Kind != HostIP || eps[1].Host != "203.0.113.7" {
		t.Errorf("IPv4-mapped host should normalise to IPv4: %+v", eps[1])
	}
	if eps[2].Kind != HostNone || eps[2].AllowedIPs[0].String() != "10.20.0.0/16" || eps[2].AllowedIPs[1].String() != "192.0.2.1/32" {
		t.Errorf("endpoint 2: %+v", eps[2])
	}
}

func TestWarnings(t *testing.T) {
	cases := map[string]string{
		"empty-binaries":               "allows nothing",
		"exact-host":                   "", // tls: skip, no warning
		"allowed-ips-overlap-loopback": "blocks every connection",
	}
	all := readFixtures(t, "good")
	for name, want := range cases {
		p, err := Load(all[name], Options{})
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(p.Warnings, "\n")
		if want == "" && got != "" {
			t.Errorf("%s: unexpected warnings %q", name, got)
		}
		if want != "" && !strings.Contains(got, want) {
			t.Errorf("%s: warnings %q should contain %q", name, got, want)
		}
	}
	p, err := Load([]byte("version: 1\nnetwork_policies:\n  r:\n    endpoints: [{host: a.example.com, port: 443}]\n    binaries: [{path: /usr/bin/curl}]\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.Warnings, "\n"), "OpenShell would terminate TLS") {
		t.Errorf("endpoint without tls: skip or protocol should warn about TLS termination, got %q", p.Warnings)
	}
}

func TestAllProblemsReported(t *testing.T) {
	_, err := Load([]byte("version: 3\nprocess:\n  run_as_user: \"0\"\nfilesystem_policy:\n  read_write: [/, relative]\n"), Options{})
	perr, ok := err.(*Error)
	if !ok {
		t.Fatalf("want *Error, got %T %v", err, err)
	}
	if len(perr.Problems) != 4 {
		t.Fatalf("want 4 problems, got %d:\n%v", len(perr.Problems), err)
	}
}
