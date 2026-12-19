//go:build linux

package linux

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ChildArg is argv[1] of the helper invocation. The main package must call
// ChildMain before anything else when it sees it.
const ChildArg = "__localshell-sandbox-child"

const (
	landlockCreateRulesetVersion = 1 << 0
	ruleTypePathBeneath          = 1
	ruleTypeNetPort              = 2
)

// ABI returns the Landlock ABI the running kernel supports (0 = none).
func ABI() int {
	v, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockCreateRulesetVersion)
	if errno != 0 {
		return 0
	}
	return int(v)
}

// Command builds the sandboxed command: localshell re-executes itself as the
// helper, which applies the plan and execs argv. env is passed through.
func Command(plan Plan, argv []string, env []string) (*exec.Cmd, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("no command")
	}
	cfg, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("/proc/self/exe", append([]string{ChildArg, string(cfg), "--"}, argv...)...)
	cmd.Env = env
	return cmd, nil
}

// ChildMain runs in the helper process. It never returns: it execs the
// command, or exits with 126 after printing why the sandbox could not be set
// up (the command is never run unconfined).
func ChildMain(args []string) {
	if len(args) < 3 || args[1] != "--" {
		childFail("bad helper arguments")
	}
	var plan Plan
	if err := json.Unmarshal([]byte(args[0]), &plan); err != nil {
		childFail("bad plan: %v", err)
	}
	argv := args[2:]
	path, err := exec.LookPath(argv[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "localshell: %v\n", err)
		os.Exit(127)
	}
	// Landlock, seccomp and no_new_privs are per-thread and survive execve;
	// stay on this thread until then.
	runtime.LockOSThread()
	if err := Enforce(plan); err != nil {
		childFail("%v", err)
	}
	err = syscall.Exec(path, argv, os.Environ())
	childFail("exec %s: %v", path, err)
}

func childFail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "localshell: sandbox setup failed: "+format+"\n", a...)
	os.Exit(126)
}

// Enforce restricts the calling thread (and what it execs) to plan. The
// caller must have locked the OS thread. On error the thread may be partly
// restricted and the process must not run the command.
func Enforce(plan Plan) error {
	if err := CheckABI(plan.ABI, ""); err != nil {
		return err
	}
	if got := ABI(); got < plan.ABI {
		return fmt.Errorf("Landlock ABI %d at planning time but %d now", plan.ABI, got)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	// Attribute layout: handled_access_fs, handled_access_net, scoped.
	attr := make([]byte, 24)
	binary.LittleEndian.PutUint64(attr[0:], plan.Handled)
	binary.LittleEndian.PutUint64(attr[8:], NetBindTCP|NetConnectTCP)
	size := 16
	if plan.ABI >= 6 {
		binary.LittleEndian.PutUint64(attr[16:], ScopeAbstractUnixSocket|ScopeSignal)
		size = 24
	}
	fd, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr[0])), uintptr(size), 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer syscall.Close(int(fd))

	for _, r := range plan.Rules {
		if r.Access == 0 {
			continue
		}
		pfd, err := unix.Open(r.Path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			// Raced away since planning; skipping only narrows access.
			continue
		}
		var pb [12]byte // struct landlock_path_beneath_attr (packed)
		binary.LittleEndian.PutUint64(pb[0:], r.Access)
		binary.LittleEndian.PutUint32(pb[8:], uint32(pfd))
		_, _, errno := syscall.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, ruleTypePathBeneath, uintptr(unsafe.Pointer(&pb[0])), 0, 0, 0)
		unix.Close(pfd)
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule %s: %w", r.Path, errno)
		}
	}
	var np [16]byte // struct landlock_net_port_attr
	binary.LittleEndian.PutUint64(np[0:], NetConnectTCP)
	binary.LittleEndian.PutUint64(np[8:], uint64(plan.ConnectPort))
	if _, _, errno := syscall.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, ruleTypeNetPort, uintptr(unsafe.Pointer(&np[0])), 0, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_add_rule port %d: %w", plan.ConnectPort, errno)
	}

	// Seccomp first would block nothing we need, but restrict_self last keeps
	// the helper able to open the rule paths above.
	if prog := SeccompProgram(); prog != nil {
		if err := installSeccomp(prog); err != nil {
			return fmt.Errorf("seccomp: %w", err)
		}
	}
	if _, _, errno := syscall.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func installSeccomp(prog []sockFilter) error {
	fp := struct {
		Len    uint16
		_      [6]byte
		Filter unsafe.Pointer
	}{Len: uint16(len(prog)), Filter: unsafe.Pointer(&prog[0])}
	_, _, errno := syscall.Syscall(unix.SYS_PRCTL, unix.PR_SET_SECCOMP, 2 /* SECCOMP_MODE_FILTER */, uintptr(unsafe.Pointer(&fp)))
	runtime.KeepAlive(prog)
	if errno != 0 {
		return errno
	}
	return nil
}
