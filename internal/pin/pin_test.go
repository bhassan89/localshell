package pin

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestChangeDetected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(p, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := New()
	for i := 0; i < 2; i++ {
		if changed, _, err := s.Check(p); err != nil || changed {
			t.Fatalf("first uses: changed=%v err=%v", changed, err)
		}
	}
	// Same size, mtime forced back: the ctime still moves, so the cache is
	// not trusted and the new content is hashed.
	fi, _ := os.Stat(p)
	if err := os.WriteFile(p, []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(p, fi.ModTime(), fi.ModTime())
	time.Sleep(10 * time.Millisecond)
	if changed, _, err := s.Check(p); err != nil || !changed {
		t.Fatalf("after rewrite: changed=%v err=%v", changed, err)
	}
}

func TestReplacedFileDetected(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tool")
	os.WriteFile(p, []byte("original"), 0o755)
	s := New()
	s.Check(p)
	tmp := filepath.Join(dir, "new")
	os.WriteFile(tmp, []byte("replaced"), 0o755)
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	if changed, _, _ := s.Check(p); !changed {
		t.Fatal("replacing the file must be detected")
	}
}

func TestMissingCountsAsChanged(t *testing.T) {
	if changed, _, err := New().Check("/nonexistent/tool"); !changed || err == nil {
		t.Fatal("unreadable executable must count as changed")
	}
}
