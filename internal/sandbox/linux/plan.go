// Package linux confines a command on Linux with Landlock (filesystem and
// TCP connect), no_new_privs and an optional seccomp filter. The planning
// code is plain Go and is tested on every OS; enforcement needs Linux.
//
// Landlock restricts the calling thread, so the sandbox is applied by a
// helper: localshell re-executes itself, the helper restricts itself and then
// execs the real command in place. The PID the proxy sees is therefore the
// command's PID.
package linux

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bhassan89/localshell/internal/policy"
)

// Landlock filesystem access rights (include/uapi/linux/landlock.h).
const (
	AccessExecute    uint64 = 1 << 0
	AccessWriteFile  uint64 = 1 << 1
	AccessReadFile   uint64 = 1 << 2
	AccessReadDir    uint64 = 1 << 3
	AccessRemoveDir  uint64 = 1 << 4
	AccessRemoveFile uint64 = 1 << 5
	AccessMakeChar   uint64 = 1 << 6
	AccessMakeDir    uint64 = 1 << 7
	AccessMakeReg    uint64 = 1 << 8
	AccessMakeSock   uint64 = 1 << 9
	AccessMakeFifo   uint64 = 1 << 10
	AccessMakeBlock  uint64 = 1 << 11
	AccessMakeSym    uint64 = 1 << 12
	AccessRefer      uint64 = 1 << 13 // ABI 2
	AccessTruncate   uint64 = 1 << 14 // ABI 3
)

// Landlock network access rights (ABI 4).
const (
	NetBindTCP    uint64 = 1 << 0
	NetConnectTCP uint64 = 1 << 1
)

// Landlock scopes (ABI 6).
const (
	ScopeAbstractUnixSocket uint64 = 1 << 0
	ScopeSignal             uint64 = 1 << 1
)

// MinNetABI is the first Landlock ABI that can restrict TCP connect.
const MinNetABI = 4

// fileOnly are the rights that may be attached to a non-directory.
const fileOnly = AccessExecute | AccessWriteFile | AccessReadFile | AccessTruncate

// SystemReadOnly are paths every program needs to start, besides what the
// policy baseline already adds.
var SystemReadOnly = []string{
	"/usr", "/lib", "/lib32", "/lib64", "/bin", "/sbin",
	"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
	"/dev/zero", "/dev/urandom", "/dev/random",
}

// SystemReadWrite are device files programs open for writing.
var SystemReadWrite = []string{"/dev/null", "/dev/tty"}

// FSAccess returns the filesystem rights Landlock can handle at abi.
func FSAccess(abi int) uint64 {
	m := AccessExecute | AccessWriteFile | AccessReadFile | AccessReadDir |
		AccessRemoveDir | AccessRemoveFile | AccessMakeChar | AccessMakeDir |
		AccessMakeReg | AccessMakeSock | AccessMakeFifo | AccessMakeBlock | AccessMakeSym
	if abi >= 2 {
		m |= AccessRefer
	}
	if abi >= 3 {
		m |= AccessTruncate
	}
	return m
}

// Rule grants Access to Path (a directory tree or a single file).
type Rule struct {
	Path   string `json:"path"`
	Access uint64 `json:"access"`
	IsDir  bool   `json:"is_dir"`
}

// Plan is what the sandbox enforces.
type Plan struct {
	// ABI is the Landlock ABI the plan was made for.
	ABI int `json:"abi"`
	// Handled is the set of filesystem rights the ruleset denies by default.
	Handled uint64 `json:"handled"`
	Rules   []Rule `json:"rules"`
	// ConnectPort is the only TCP port reachable (on any address; the proxy
	// is on loopback and nothing else listens for the child to find).
	ConnectPort int `json:"connect_port"`
	// Skipped lists policy paths that do not exist here (OpenShell skips them too).
	Skipped []string `json:"-"`
	// Degraded lists protections unavailable on this kernel under best_effort.
	Degraded []string `json:"-"`
}

// ErrNoLandlock is returned when the kernel cannot enforce Landlock at all.
var ErrNoLandlock = errors.New("Landlock is not available on this kernel (needs Linux 5.13+ with Landlock enabled in the LSM list); localshell refuses to run unconfined")

// CheckABI decides whether abi is enough. The filesystem section needs ABI 1
// and confining the network needs ABI 4; both are required whatever the
// landlock.compatibility setting says, because running without them would
// leave the proxy bypassable. Under hard_requirement the full filesystem
// right set (refer, truncate: ABI 3) is required as well.
func CheckABI(abi int, compat policy.Compatibility) error {
	if abi < 1 {
		return ErrNoLandlock
	}
	if abi < MinNetABI {
		return fmt.Errorf("Landlock ABI %d cannot restrict TCP connect (needs ABI %d, Linux 6.7+); localshell refuses to run with the network unconfined", abi, MinNetABI)
	}
	if compat == policy.HardRequirement && abi < 3 {
		return fmt.Errorf("landlock.compatibility is hard_requirement but Landlock ABI %d cannot restrict refer and truncate (needs ABI 3)", abi)
	}
	return nil
}

// NewPlan translates the effective filesystem access into Landlock rules.
// Like OpenShell it skips missing paths and fails when none of the listed
// paths can be applied.
func NewPlan(fs policy.EffectiveFS, abi, proxyPort int, compat policy.Compatibility) (Plan, error) {
	p := Plan{ABI: abi, Handled: FSAccess(abi), ConnectPort: proxyPort}
	if err := CheckABI(abi, compat); err != nil {
		return p, err
	}
	if proxyPort <= 0 || proxyPort > 65535 {
		return p, fmt.Errorf("invalid proxy port %d", proxyPort)
	}
	if abi < 3 {
		p.Degraded = append(p.Degraded, "file truncation is not restricted (Landlock ABI < 3)")
	}
	rules := map[string]Rule{}
	add := func(listed string, access uint64, required bool) {
		real, err := filepath.EvalSymlinks(listed)
		if err != nil {
			if required {
				p.Skipped = append(p.Skipped, listed)
			}
			return
		}
		fi, err := os.Stat(real)
		if err != nil {
			if required {
				p.Skipped = append(p.Skipped, listed)
			}
			return
		}
		r := Rule{Path: real, IsDir: fi.IsDir()}
		r.Access = rightsFor(access, p.Handled, r.IsDir)
		if old, ok := rules[real]; ok {
			r.Access |= old.Access
		}
		rules[real] = r
	}
	ro := AccessExecute | AccessReadFile | AccessReadDir
	rw := p.Handled
	for _, s := range SystemReadOnly {
		add(s, ro, false)
	}
	for _, s := range SystemReadWrite {
		add(s, rw, false)
	}
	listed := 0
	for _, s := range fs.ReadOnly {
		listed++
		add(s, ro, true)
	}
	for _, s := range fs.ReadWrite {
		listed++
		add(s, rw, true)
	}
	if listed > 0 && listed == len(p.Skipped) {
		return p, fmt.Errorf("none of the filesystem paths in the policy exist on this machine: %s", strings.Join(p.Skipped, " "))
	}
	for _, r := range rules {
		p.Rules = append(p.Rules, r)
	}
	sort.Slice(p.Rules, func(i, j int) bool { return p.Rules[i].Path < p.Rules[j].Path })
	return p, nil
}

// rightsFor narrows want to what handled covers and, for a file, to the
// rights Landlock accepts on a non-directory (anything else is EINVAL).
func rightsFor(want, handled uint64, isDir bool) uint64 {
	a := want & handled
	if !isDir {
		a &= fileOnly
	}
	return a
}

// CheckIdentity enforces process.run_as_user / run_as_group: localshell runs
// the command as the invoking user, so any other value is refused.
func CheckIdentity(user, group string) error {
	check := func(v, cur, what string) error {
		if v == "" || v == cur {
			return nil
		}
		return errors.New("process." + what + "=" + fmt.Sprintf("%q", v) + " is not supported on Linux: localshell runs the command as the current user (" + cur + ")")
	}
	if err := check(user, fmt.Sprint(os.Getuid()), "run_as_user"); err != nil {
		return err
	}
	return check(group, fmt.Sprint(os.Getgid()), "run_as_group")
}
