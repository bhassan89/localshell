//go:build darwin

package identity

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestParseLsof(t *testing.T) {
	out := []byte("p100\nf4\nn127.0.0.1:5001->127.0.0.1:4000\np200\nf9\nn127.0.0.1:4000->127.0.0.1:5001\n")
	client := netip.MustParseAddrPort("127.0.0.1:5001")
	server := netip.MustParseAddrPort("127.0.0.1:4000")
	if pid, err := parseLsof(out, client, server); err != nil || pid != 100 {
		t.Fatalf("got %d %v, want 100", pid, err)
	}
	if _, err := parseLsof(out, server, netip.MustParseAddrPort("127.0.0.1:1")); err == nil {
		t.Fatal("want error for unknown connection")
	}
}

// A real loopback connection from this test process maps back to its own
// PID and executable.
func TestDarwinOwnConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	server := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	sys := Darwin{}
	pid, err := sys.SocketOwner(client, server)
	if err != nil {
		t.Fatal(err)
	}
	if pid != os.Getpid() {
		t.Fatalf("socket owner %d, want %d", pid, os.Getpid())
	}
	exe, err := sys.Exe(pid)
	if err != nil {
		t.Fatal(err)
	}
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	if exe != self {
		t.Fatalf("exe %q, want %q", exe, self)
	}
	ppid, err := sys.Parent(pid)
	if err != nil || ppid != os.Getppid() {
		t.Fatalf("parent %d %v, want %d", ppid, err, os.Getppid())
	}
	chain, err := (&Resolver{Sys: sys, Root: os.Getpid()}).Lookup(client, server)
	if err != nil || len(chain) != 1 || chain[0].Exe != self {
		t.Fatalf("chain %+v %v", chain, err)
	}
}

func TestDarwinExeResolvesSymlinks(t *testing.T) {
	// /bin/sh is a real file; check the kernel path matches EvalSymlinks
	// for our own binary, which lives under /private/var (via /var).
	exe, err := Darwin{}.Exe(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(exe)
	if real != exe {
		t.Fatalf("kernel path %q is not a real path (%q)", exe, real)
	}
}

func TestParseLsofSharedSocketRejected(t *testing.T) {
	out := []byte("p100\nf4\nn127.0.0.1:5001->127.0.0.1:4000\np300\nf4\nn127.0.0.1:5001->127.0.0.1:4000\n")
	client := netip.MustParseAddrPort("127.0.0.1:5001")
	server := netip.MustParseAddrPort("127.0.0.1:4000")
	if _, err := parseLsof(out, client, server); err == nil {
		t.Fatal("want error when two processes hold the socket")
	}
}
