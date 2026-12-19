//go:build linux

package identity

import (
	"net"
	"os"
	"testing"
)

func TestLinuxOwnConnection(t *testing.T) {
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
	sys := &Linux{}
	pid, err := sys.SocketOwner(client, server)
	if err != nil || pid != os.Getpid() {
		t.Fatalf("owner %d %v, want %d", pid, err, os.Getpid())
	}
	if ppid, err := sys.Parent(pid); err != nil || ppid != os.Getppid() {
		t.Fatalf("parent %d %v", ppid, err)
	}
}
