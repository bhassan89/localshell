//go:build linux

package linux

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/bhassan89/localshell/internal/policy"
)

// The test binary doubles as the sandbox helper.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ChildArg {
		ChildMain(os.Args[2:])
	}
	os.Exit(m.Run())
}

func sandboxed(t *testing.T, plan Plan, sh string) (string, error) {
	t.Helper()
	cmd, err := Command(plan, []string{"/bin/sh", "-c", sh}, os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestEnforce(t *testing.T) {
	abi := ABI()
	if CheckABI(abi, policy.BestEffort) != nil {
		t.Skipf("Landlock ABI %d cannot confine network; need ABI >= %d", abi, MinNetABI)
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	allowed, denied := t.TempDir(), t.TempDir()
	secret := filepath.Join(denied, "secret")
	os.WriteFile(secret, []byte("x"), 0o600)

	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	go func() {
		for {
			c, err := proxy.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := proxy.Addr().(*net.TCPAddr).Port
	oport := other.Addr().(*net.TCPAddr).Port

	plan, err := NewPlan(policy.EffectiveFS{ReadWrite: []string{allowed}}, abi, port, policy.BestEffort)
	if err != nil {
		t.Fatal(err)
	}

	if out, err := sandboxed(t, plan, "echo hi > "+filepath.Join(allowed, "ok")); err != nil {
		t.Fatalf("write in allowed dir failed: %v: %s", err, out)
	}
	if out, err := sandboxed(t, plan, "cat "+secret); err == nil {
		t.Fatalf("read outside policy succeeded: %s", out)
	}
	if out, err := sandboxed(t, plan, "echo x > "+filepath.Join(denied, "new")); err == nil {
		t.Fatalf("write outside policy succeeded: %s", out)
	}

	// TCP: only the proxy port. Use bash's /dev/tcp if present, else skip.
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Log("no bash: skipping network checks")
		return
	}
	plan.Rules = append(plan.Rules, Rule{Path: filepath.Dir(bash), Access: AccessExecute | AccessReadFile | AccessReadDir, IsDir: true})
	connect := func(p int) error {
		cmd, _ := Command(plan, []string{bash, "-c", "exec 3<>/dev/tcp/127.0.0.1/" + strconv.Itoa(p)}, os.Environ())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("connect %d: %v %s", p, err, strings.TrimSpace(string(out)))
		}
		return err
	}
	if err := connect(port); err != nil {
		t.Errorf("connect to proxy port blocked")
	}
	if err := connect(oport); err == nil {
		t.Errorf("connect to other loopback port allowed")
	}
}
