// Package identity finds which process opened a connection to the proxy, and
// the chain of its ancestors up to the sandbox root.
package identity

import (
	"errors"
	"fmt"
	"net/netip"
)

// Process is one entry of a chain.
type Process struct {
	PID int
	// Exe is the real path of the executable, as the kernel reports it.
	Exe string
}

// System is the OS-specific part: who owns a socket, and a process's parent
// and executable. Implementations exist for macOS and Linux; tests use a fake.
type System interface {
	// SocketOwner returns the PID holding the client end of the TCP
	// connection client -> server.
	SocketOwner(client, server netip.AddrPort) (int, error)
	// Parent returns the parent PID of pid.
	Parent(pid int) (int, error)
	// Exe returns the real path of pid's executable.
	Exe(pid int) (string, error)
}

// ErrOutsideSandbox means the connecting process is not a descendant of the
// sandbox root. Any local process can connect to a loopback port; only
// processes started inside the sandbox may use the proxy.
var ErrOutsideSandbox = errors.New("process is not inside this sandbox")

const maxDepth = 256

// Resolver maps proxy connections to process chains.
type Resolver struct {
	Sys System
	// Root is the PID of the sandboxed command. Chains stop at it.
	Root int
}

// Lookup returns the chain for a connection: the process that owns the
// client socket first, then its ancestors up to and including Root. It fails
// when any step fails or when Root is not an ancestor; the caller must deny.
func (r *Resolver) Lookup(client, server netip.AddrPort) ([]Process, error) {
	pid, err := r.Sys.SocketOwner(client, server)
	if err != nil {
		return nil, fmt.Errorf("socket owner of %s: %w", client, err)
	}
	var chain []Process
	for depth := 0; ; depth++ {
		if depth > maxDepth || pid <= 1 {
			return nil, ErrOutsideSandbox
		}
		exe, err := r.Sys.Exe(pid)
		if err != nil {
			return nil, fmt.Errorf("executable of pid %d: %w", pid, err)
		}
		chain = append(chain, Process{PID: pid, Exe: exe})
		if pid == r.Root {
			return chain, nil
		}
		if pid, err = r.Sys.Parent(pid); err != nil {
			return nil, fmt.Errorf("parent of pid %d: %w", chain[len(chain)-1].PID, err)
		}
	}
}

// soleOwner picks the owner out of every process found holding a socket. A
// socket shared by several processes (inherited across fork, passed over a
// unix socket) cannot be attributed to one of them, and the first match could
// be a helper with a more permissive identity than the process that writes
// to it, so it is refused.
func soleOwner(pids []int) (int, error) {
	if len(pids) == 0 {
		return 0, fmt.Errorf("no process holds the socket")
	}
	for _, p := range pids[1:] {
		if p != pids[0] {
			return 0, fmt.Errorf("socket is held by more than one process (%d and %d)", pids[0], p)
		}
	}
	return pids[0], nil
}
