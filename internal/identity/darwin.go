//go:build darwin

package identity

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Darwin implements System with proc_info(2) for executable paths,
// sysctl kern.proc.pid for parents, and lsof for socket ownership.
type Darwin struct{}

func NewSystem() System { return Darwin{} }

const (
	sysProcInfo          = 336 // SYS_PROC_INFO
	procInfoCallPidinfo  = 2
	procPidPathInfo      = 11
	procPidPathInfoBytes = 4 * 1024 // PROC_PIDPATHINFO_MAXSIZE
)

// Exe calls proc_info(PROC_PIDPATHINFO), the syscall behind libproc's
// proc_pidpath. The kernel returns the path of the executable's vnode, so
// symlinks are already resolved.
func (Darwin) Exe(pid int) (string, error) {
	buf := make([]byte, procPidPathInfoBytes)
	_, _, errno := unix.Syscall6(sysProcInfo, procInfoCallPidinfo, uintptr(pid), procPidPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return "", errno
	}
	n := bytes.IndexByte(buf, 0)
	if n <= 0 {
		return "", fmt.Errorf("empty path")
	}
	return string(buf[:n]), nil
}

func (Darwin) Parent(pid int) (int, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	if int(k.Proc.P_pid) != pid {
		return 0, fmt.Errorf("no such process")
	}
	return int(k.Eproc.Ppid), nil
}

// SocketOwner asks lsof which process has the connection client -> server.
// Walking every process's file descriptors through proc_pidfdinfo would
// avoid the fork, at the cost of decoding struct socket_fdinfo by hand.
func (Darwin) SocketOwner(client, server netip.AddrPort) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-w",
		"-iTCP@"+client.String(), "-sTCP:ESTABLISHED", "-Fpn").Output()
	if err != nil && len(out) == 0 {
		return 0, fmt.Errorf("lsof: %w", err)
	}
	return parseLsof(out, client, server)
}

func parseLsof(out []byte, client, server netip.AddrPort) (int, error) {
	want := client.String() + "->" + server.String()
	pid := 0
	var holders []int
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "p"):
			pid, _ = strconv.Atoi(line[1:])
		case strings.HasPrefix(line, "n") && line[1:] == want && pid > 0:
			holders = append(holders, pid)
		}
	}
	if len(holders) == 0 {
		return 0, fmt.Errorf("no process holds %s", want)
	}
	return soleOwner(holders)
}
