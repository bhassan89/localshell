// Package pin records the sha256 of each executable the first time it takes
// part in a connection and reports later changes, as OpenShell does.
package pin

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

type statKey struct {
	ino   uint64
	dev   uint64
	size  int64
	mtime time.Time
	ctime int64
}

type entry struct {
	key  statKey
	hash string
}

// Store is safe for concurrent use.
type Store struct {
	mu    sync.Mutex
	first map[string]string // path -> hash recorded on first use
	cache map[string]entry  // path -> last computed hash and the stat it was for
}

func New() *Store {
	return &Store{first: map[string]string{}, cache: map[string]entry{}}
}

// Check hashes path (reusing the last hash when inode, size, mtime and ctime
// are unchanged) and reports whether it differs from the first recorded
// hash. An unreadable executable counts as changed.
//
// There is a window between hashing and the kernel running the file; this
// detects replaced binaries, it does not make replacing them impossible.
func (s *Store) Check(path string) (changed bool, hash string, err error) {
	h, err := s.hash(path)
	if err != nil {
		return true, "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	first, ok := s.first[path]
	if !ok {
		s.first[path] = h
		return false, h, nil
	}
	return first != h, h, nil
}

func (s *Store) hash(path string) (string, error) {
	// Open first and stat the open file, so the cache key and the hashed
	// bytes always describe the same file even if the path is swapped
	// between the two steps.
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	key := statKey{size: fi.Size(), mtime: fi.ModTime()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		key.ino, key.dev = uint64(st.Ino), uint64(st.Dev)
		key.ctime = ctimeNanos(st)
	}
	s.mu.Lock()
	e, ok := s.cache[path]
	s.mu.Unlock()
	if ok && e.key == key {
		return e.hash, nil
	}
	d := sha256.New()
	if _, err := io.Copy(d, f); err != nil {
		return "", err
	}
	h := hex.EncodeToString(d.Sum(nil))
	s.mu.Lock()
	s.cache[path] = entry{key: key, hash: h}
	s.mu.Unlock()
	return h, nil
}
