package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cli(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

func policyFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "testdata", "policies", dir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no policies in %s: %v", dir, err)
	}
	return files
}

func pol(dir, name string) string {
	return filepath.Join("..", "..", "testdata", "policies", dir, name+".yaml")
}

func TestNoArgsAndUnknownCommand(t *testing.T) {
	code, _, stderr := runCLI(t)
	if code != 2 || !strings.Contains(stderr, "usage:") {
		t.Fatalf("no args: code=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI(t, "bogus")
	if code != 2 || !strings.Contains(stderr, `unknown command "bogus"`) {
		t.Fatalf("unknown: code=%d stderr=%q", code, stderr)
	}
}

func TestHelpAndVersion(t *testing.T) {
	for _, a := range []string{"help", "-h", "--help"} {
		code, stdout, _ := runCLI(t, a)
		if code != 0 || !strings.Contains(stdout, "localshell run") {
			t.Errorf("%s: code=%d stdout=%q", a, code, stdout)
		}
	}
	for _, a := range []string{"version", "--version"} {
		code, stdout, _ := runCLI(t, a)
		if code != 0 || !strings.HasPrefix(stdout, "localshell ") {
			t.Errorf("%s: code=%d stdout=%q", a, code, stdout)
		}
	}
}

func TestCheckGood(t *testing.T) {
	for _, f := range policyFiles(t, "good") {
		code, stdout, stderr := runCLI(t, "check", f)
		if code != 0 {
			t.Errorf("%s: code=%d stderr=%q", f, code, stderr)
			continue
		}
		if !strings.HasPrefix(stdout, f+": ok\n") || !strings.Contains(stdout, "network rules:") {
			t.Errorf("%s: unexpected output %q", f, stdout)
		}
	}
}

func TestCheckBad(t *testing.T) {
	for _, f := range policyFiles(t, "bad") {
		code, stdout, stderr := runCLI(t, "check", f)
		if code != 1 || stdout != "" || !strings.Contains(stderr, f) {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", f, code, stdout, stderr)
		}
	}
}

func TestCheckUnsupportedFailsClosed(t *testing.T) {
	for _, f := range policyFiles(t, "unsupported") {
		code, stdout, stderr := runCLI(t, "check", f)
		if code != 1 || stdout != "" {
			t.Errorf("%s: code=%d stdout=%q stderr=%q", f, code, stdout, stderr)
		}
	}
}

func TestCheckOpenShellQuickstart(t *testing.T) {
	// The quickstart uses request inspection: refused by default, accepted
	// with the inspected endpoint dropped under --l4-only.
	f := pol("openshell", "quickstart")
	code, _, stderr := runCLI(t, "check", f)
	if code != 1 || !strings.Contains(stderr, "not supported") {
		t.Errorf("code=%d stderr=%q", code, stderr)
	}
	code, stdout, stderr := runCLI(t, "check", "--l4-only", f)
	if code != 0 || !strings.Contains(stdout, "dropped by --l4-only") {
		t.Errorf("--l4-only: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestCheckFlagsAnywhere(t *testing.T) {
	f := pol("openshell", "quickstart")
	code, stdout, _ := runCLI(t, "check", f, "--l4-only")
	if code != 0 || !strings.Contains(stdout, "ok") {
		t.Fatalf("flag after file: code=%d stdout=%q", code, stdout)
	}
}

func TestCheckWorkdirSummary(t *testing.T) {
	code, stdout, _ := runCLI(t, "check", "--workdir", "/work", pol("good", "minimal"))
	if code != 0 || !strings.Contains(stdout, "include_workdir: true") {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}

func TestCheckUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"check"},
		{"check", "a.yaml", "b.yaml"},
		{"check", "--nope", "a.yaml"},
	} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%v: code=%d, want 2", args, code)
		}
	}
	code, _, stderr := runCLI(t, "check", filepath.Join(t.TempDir(), "missing.yaml"))
	if code != 1 || stderr == "" {
		t.Errorf("missing file: code=%d stderr=%q", code, stderr)
	}
}

func TestExplain(t *testing.T) {
	f := pol("good", "exact-host")
	base := []string{"explain", f, "--binary", "/usr/bin/curl", "--host", "api.example.com", "--port", "443"}

	code, stdout, _ := runCLI(t, base...)
	if code != 0 || !strings.Contains(stdout, "decision: allow") || !strings.Contains(stdout, "pass --ip") {
		t.Errorf("allow: code=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = runCLI(t, append(base, "--ip", "93.184.216.34")...)
	if code != 0 || !strings.Contains(stdout, "decision: allow") || strings.Contains(stdout, "pass --ip") {
		t.Errorf("allow with ip: code=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = runCLI(t, append(base, "--ip", "127.0.0.1")...)
	if code != 3 || !strings.Contains(stdout, "decision: deny") || !strings.Contains(stdout, "code:     ssrf_denied") {
		t.Errorf("loopback: code=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = runCLI(t, "explain", f, "--binary", "/bin/sh", "--host", "api.example.com", "--port", "443")
	if code != 3 || !strings.Contains(stdout, "code:     policy_denied") || !strings.Contains(stdout, "not allowed") {
		t.Errorf("wrong binary: code=%d stdout=%q", code, stdout)
	}

	code, stdout, _ = runCLI(t, "explain", f, "--binary", "/usr/bin/curl", "--host", "other.example.com", "--port", "443")
	if code != 3 || !strings.Contains(stdout, "decision: deny") {
		t.Errorf("wrong host: code=%d stdout=%q", code, stdout)
	}

	// An allowed ancestor lets a child binary through.
	code, stdout, _ = runCLI(t, "explain", f, "--binary", "/bin/sh", "--ancestor", "/usr/bin/curl",
		"--host", "api.example.com", "--port", "443")
	if code != 0 || !strings.Contains(stdout, "decision: allow") {
		t.Errorf("ancestor: code=%d stdout=%q", code, stdout)
	}
}

func TestExplainErrors(t *testing.T) {
	f := pol("good", "exact-host")
	for _, args := range [][]string{
		{"explain", f},
		{"explain", f, "--binary", "/usr/bin/curl", "--host", "h"},
		{"explain", "--binary", "/usr/bin/curl", "--host", "h", "--port", "1"},
		{"explain", f, "--binary", "/usr/bin/curl", "--host", "h", "--port", "1", "--ip", "not-an-ip"},
	} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%v: code=%d, want 2", args, code)
		}
	}
	code, _, _ := runCLI(t, "explain", pol("bad", "empty"), "--binary", "/b", "--host", "h", "--port", "1")
	if code != 1 {
		t.Errorf("bad policy: code=%d, want 1", code)
	}
	code, _, _ = runCLI(t, "explain", pol("unsupported", "access"), "--binary", "/b", "--host", "h", "--port", "1")
	if code != 1 {
		t.Errorf("unsupported policy: code=%d, want 1", code)
	}
}

func TestRunArgumentErrors(t *testing.T) {
	good := pol("good", "minimal")
	for _, args := range [][]string{
		{"run"},
		{"run", "--policy", good},     // no command
		{"run", "--", "true"},         // no policy
		{"run", "--bogus", "--", "x"}, // unknown flag
	} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%v: code=%d, want 2", args, code)
		}
	}
	// Refused before anything is started: an invalid or unsupported policy,
	// or a missing workdir. (On Linux, run is not wired yet and also fails.)
	for _, args := range [][]string{
		{"run", "--policy", pol("bad", "empty"), "--", "true"},
		{"run", "--policy", pol("unsupported", "access"), "--", "true"},
		{"run", "--policy", good, "--workdir", filepath.Join(t.TempDir(), "nope"), "--", "true"},
	} {
		code, _, stderr := runCLI(t, args...)
		if code != 1 || !strings.HasPrefix(stderr, "localshell: ") {
			t.Errorf("%v: code=%d stderr=%q, want 1", args, code, stderr)
		}
	}
}

func TestParseInterspersed(t *testing.T) {
	var out, errb bytes.Buffer
	code := cli([]string{"check", pol("good", "minimal"), "--workdir", "/x"}, nil, &out, &errb)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q", code, errb.String())
	}
}

func TestProxyEnv(t *testing.T) {
	env := proxyEnv([]string{"PATH=/bin", "http_proxy=http://old", "HTTPS_PROXY=x", "NO_PROXY=a", "HOME=/h"}, 4321)
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	if m["PATH"] != "/bin" || m["HOME"] != "/h" {
		t.Errorf("unrelated vars lost: %v", env)
	}
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		if m[k] != "http://127.0.0.1:4321" {
			t.Errorf("%s=%q", k, m[k])
		}
	}
	for _, k := range []string{"ALL_PROXY", "all_proxy"} {
		if m[k] != "socks5h://127.0.0.1:4321" {
			t.Errorf("%s=%q", k, m[k])
		}
	}
	if m["NO_PROXY"] != "" || m["no_proxy"] != "" {
		t.Errorf("NO_PROXY not cleared: %v", env)
	}
	n := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, "http_proxy=") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("http_proxy appears %d times", n)
	}
}

func TestFileDigest(t *testing.T) {
	if fileDigest(filepath.Join(t.TempDir(), "missing")) != nil {
		t.Error("missing file should give nil digest")
	}
	a, b := fileDigest(pol("good", "minimal")), fileDigest(pol("good", "exact-host"))
	if a == nil || b == nil || bytes.Equal(a, b) {
		t.Error("digests should exist and differ")
	}
}
