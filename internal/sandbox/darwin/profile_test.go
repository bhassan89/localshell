package darwin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bhassan89/localshell/internal/policy"
)

func TestPlanAndProfile(t *testing.T) {
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	rw := filepath.Join(dir, "rw")
	os.Mkdir(ro, 0o755)
	os.Mkdir(rw, 0o755)
	link := filepath.Join(dir, "link")
	os.Symlink(ro, link)
	plan, err := NewPlan(policy.EffectiveFS{ReadOnly: []string{link, "/does/not/exist"}, ReadWrite: []string{rw}}, rw)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Skipped) != 1 || plan.Skipped[0] != "/does/not/exist" {
		t.Fatalf("skipped %v", plan.Skipped)
	}
	realRO, _ := filepath.EvalSymlinks(ro)
	realRW, _ := filepath.EvalSymlinks(rw)
	prof := Profile(plan, 4321)
	for _, want := range []string{
		"(deny default)",
		`(subpath "` + realRO + `")`,
		`(allow network-outbound (remote ip "localhost:4321"))`,
	} {
		if !strings.Contains(prof, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
	writes := prof[strings.Index(prof, "(allow file-write*"):]
	writes = writes[:strings.Index(writes, ")\n(")]
	if !strings.Contains(writes, realRW) || strings.Contains(writes, realRO) {
		t.Errorf("write block wrong:\n%s", writes)
	}
	if strings.Contains(prof, "(allow network*") || strings.Contains(prof, "(allow default") {
		t.Error("profile must not allow network or everything")
	}
}

func TestPlanFailsWhenNothingApplies(t *testing.T) {
	if _, err := NewPlan(policy.EffectiveFS{ReadOnly: []string{"/nope/a"}, ReadWrite: []string{"/nope/b"}}, ""); err == nil {
		t.Fatal("want error when no listed path exists")
	}
}

func TestQuote(t *testing.T) {
	if got := quote(`/a "b"\c`); got != `"/a \"b\"\\c"` {
		t.Fatalf("got %s", got)
	}
}

func TestProtectedPathsAreDeniedAfterAllows(t *testing.T) {
	dir := t.TempDir()
	real, _ := filepath.EvalSymlinks(dir)
	plan, err := NewPlan(policy.EffectiveFS{ReadWrite: []string{dir}}, dir)
	if err != nil {
		t.Fatal(err)
	}
	pol := filepath.Join(real, "policy.yaml")
	plan.Protected = []string{pol, real}
	prof := Profile(plan, 1)
	i := strings.Index(prof, `(deny file-write* (literal "`+pol+`")`)
	if i < 0 || i < strings.Index(prof, "(allow file-write*") {
		t.Fatalf("policy file must be denied after the write allow:\n%s", prof)
	}
	if !strings.Contains(prof, `(literal "`+real+`")`) {
		t.Fatal("ancestor directory entry must be protected from rename")
	}
}

func TestControlCharactersInPathsRejected(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "a\nb)(allow default)")
	os.Mkdir(bad, 0o755)
	if _, err := NewPlan(policy.EffectiveFS{ReadWrite: []string{bad}}, ""); err == nil {
		t.Fatal("paths with control characters must be refused")
	}
}
