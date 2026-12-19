//go:build linux

package identity

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
)

// Linux implements System with procfs. NetPID selects whose network
// namespace /proc/<pid>/net/tcp is read from; the sandbox runs in its own.
type Linux struct {
	NetPID int
	Proc   string // procfs mount, "/proc" when empty
}

func NewSystem() System { return &Linux{} }

func (l *Linux) proc() string {
	if l.Proc == "" {
		return "/proc"
	}
	return l.Proc
}

func (l *Linux) Exe(pid int) (string, error) {
	return os.Readlink(filepath.Join(l.proc(), strconv.Itoa(pid), "exe"))
}

func (l *Linux) Parent(pid int) (int, error) {
	b, err := os.ReadFile(filepath.Join(l.proc(), strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0, err
	}
	return parseStatPPID(string(b))
}

// SocketOwner finds the socket inode in /proc/<NetPID>/net/tcp{,6}, then the
// process with that inode among its file descriptors.
func (l *Linux) SocketOwner(client, server netip.AddrPort) (int, error) {
	netPID := "self"
	if l.NetPID > 0 {
		netPID = strconv.Itoa(l.NetPID)
	}
	var inode string
	for _, f := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile(filepath.Join(l.proc(), netPID, "net", f))
		if err != nil {
			continue
		}
		if inode = findInode(string(b), client, server); inode != "" {
			break
		}
	}
	if inode == "" || inode == "0" {
		return 0, fmt.Errorf("no socket %s -> %s", client, server)
	}
	target := "socket:[" + inode + "]"
	pids, err := os.ReadDir(l.proc())
	if err != nil {
		return 0, err
	}
	var holders []int
	for _, d := range pids {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join(l.proc(), d.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			if link, err := os.Readlink(filepath.Join(fdDir, fd.Name())); err == nil && link == target {
				holders = append(holders, pid)
				break
			}
		}
	}
	if len(holders) == 0 {
		return 0, fmt.Errorf("no process holds socket inode %s", inode)
	}
	return soleOwner(holders)
}
