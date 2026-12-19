package linux

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhassan89/localshell/internal/policy"
)

func TestCheckABI(t *testing.T) {
	cases := []struct {
		abi    int
		compat policy.Compatibility
		ok     bool
	}{
		{0, policy.BestEffort, false},
		{3, policy.BestEffort, false}, // no TCP confinement: refuse
		{4, policy.BestEffort, true},
		{6, policy.HardRequirement, true},
	}
	for _, c := range cases {
		if err := CheckABI(c.abi, c.compat); (err == nil) != c.ok {
			t.Errorf("abi %d %s: err=%v, want ok=%v", c.abi, c.compat, err, c.ok)
		}
	}
}

func TestNewPlan(t *testing.T) {
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	rw := filepath.Join(dir, "rw")
	file := filepath.Join(dir, "f.txt")
	for _, d := range []string{ro, rw} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	fs := policy.EffectiveFS{ReadOnly: []string{ro, filepath.Join(dir, "missing")}, ReadWrite: []string{rw, file}}
	p, err := NewPlan(fs, 4, 8080, policy.BestEffort)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Skipped) != 1 || !strings.HasSuffix(p.Skipped[0], "missing") {
		t.Errorf("skipped = %v", p.Skipped)
	}
	byPath := map[string]Rule{}
	for _, r := range p.Rules {
		byPath[r.Path] = r
	}
	real := func(s string) string { r, _ := filepath.EvalSymlinks(s); return r }
	if r := byPath[real(ro)]; r.Access&AccessWriteFile != 0 || r.Access&AccessReadFile == 0 || !r.IsDir {
		t.Errorf("ro rule = %+v", r)
	}
	if r := byPath[real(rw)]; r.Access != FSAccess(4) {
		t.Errorf("rw rule = %+v", r)
	}
	if r := byPath[real(file)]; r.IsDir || r.Access&^fileOnly != 0 || r.Access&AccessWriteFile == 0 {
		t.Errorf("file rule = %+v", r)
	}
	if p.ConnectPort != 8080 {
		t.Errorf("port = %d", p.ConnectPort)
	}
}

func TestNewPlanNoPathsExist(t *testing.T) {
	fs := policy.EffectiveFS{ReadOnly: []string{"/nonexistent-a"}, ReadWrite: []string{"/nonexistent-b"}}
	if _, err := NewPlan(fs, 4, 1, policy.BestEffort); err == nil {
		t.Fatal("want error when no policy path exists")
	}
}

func TestNewPlanRefusesOldKernel(t *testing.T) {
	if _, err := NewPlan(policy.EffectiveFS{}, 2, 1, policy.BestEffort); err == nil {
		t.Fatal("ABI 2 must be refused (no network confinement)")
	}
}

func TestFSAccessByABI(t *testing.T) {
	if FSAccess(1)&AccessTruncate != 0 || FSAccess(2)&AccessRefer == 0 || FSAccess(3)&AccessTruncate == 0 {
		t.Fatal("rights not gated by ABI")
	}
}

func TestSeccompProgram(t *testing.T) {
	if seccompFor("riscv64") != nil {
		t.Fatal("unsupported arch should have no filter")
	}
	for _, a := range []string{"amd64", "arm64"} {
		p := seccompFor(a)
		if len(p) == 0 {
			t.Fatal(a)
		}
		// Every jump must land inside the program.
		for i, in := range p {
			if in.Code&0x07 == bpfJMP {
				for _, off := range []int{int(in.Jt), int(in.Jf)} {
					if i+1+off >= len(p) {
						t.Errorf("%s insn %d jumps out of range", a, i)
					}
				}
			}
		}
		if last := p[len(p)-1]; last.K != seccompRetAllow {
			t.Errorf("%s: last insn must allow", a)
		}
	}
}
