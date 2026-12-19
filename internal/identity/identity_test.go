package identity

import (
	"errors"
	"net/netip"
	"testing"
)

type fakeSys struct {
	owner   int
	parents map[int]int
	exes    map[int]string
}

func (f fakeSys) SocketOwner(netip.AddrPort, netip.AddrPort) (int, error) {
	if f.owner == 0 {
		return 0, errors.New("gone")
	}
	return f.owner, nil
}
func (f fakeSys) Parent(pid int) (int, error) {
	p, ok := f.parents[pid]
	if !ok {
		return 0, errors.New("no such process")
	}
	return p, nil
}
func (f fakeSys) Exe(pid int) (string, error) {
	e, ok := f.exes[pid]
	if !ok {
		return "", errors.New("no such process")
	}
	return e, nil
}

var tree = fakeSys{
	owner:   40,
	parents: map[int]int{40: 30, 30: 20, 20: 10, 10: 1, 99: 1},
	exes:    map[int]string{40: "/usr/bin/curl", 30: "/bin/sh", 20: "/opt/agent", 10: "/bin/zsh", 99: "/usr/bin/curl"},
}

var c, s = netip.MustParseAddrPort("127.0.0.1:50000"), netip.MustParseAddrPort("127.0.0.1:40000")

func TestChainStopsAtRoot(t *testing.T) {
	r := Resolver{Sys: tree, Root: 20}
	chain, err := r.Lookup(c, s)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range chain {
		got = append(got, p.Exe)
	}
	// /bin/zsh started localshell; it is outside the sandbox and must not
	// appear, or a rule naming the user's shell would match everything.
	want := []string{"/usr/bin/curl", "/bin/sh", "/opt/agent"}
	if len(got) != len(want) {
		t.Fatalf("chain %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("chain %v, want %v", got, want)
		}
	}
}

func TestOutsideSandbox(t *testing.T) {
	sys := tree
	sys.owner = 99 // a process that is not under the root
	r := Resolver{Sys: sys, Root: 20}
	if _, err := r.Lookup(c, s); !errors.Is(err, ErrOutsideSandbox) {
		t.Fatalf("want ErrOutsideSandbox, got %v", err)
	}
}

func TestLookupErrorsDeny(t *testing.T) {
	sys := tree
	sys.owner = 0
	if _, err := (&Resolver{Sys: sys, Root: 20}).Lookup(c, s); err == nil {
		t.Fatal("socket owner failure must be an error")
	}
	sys = fakeSys{owner: 40, parents: map[int]int{}, exes: tree.exes}
	if _, err := (&Resolver{Sys: sys, Root: 20}).Lookup(c, s); err == nil {
		t.Fatal("missing parent must be an error")
	}
}

func TestSoleOwner(t *testing.T) {
	if pid, err := soleOwner([]int{7, 7}); err != nil || pid != 7 {
		t.Fatalf("got %d %v", pid, err)
	}
	if _, err := soleOwner([]int{7, 9}); err == nil {
		t.Fatal("a socket held by two processes must not be attributed to either")
	}
	if _, err := soleOwner(nil); err == nil {
		t.Fatal("no holder must be an error")
	}
}
