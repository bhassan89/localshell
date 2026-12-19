// Package darwin confines a command on macOS with Seatbelt (sandbox-exec).
// The profile generator is plain Go and is tested on every OS; running it
// needs macOS.
package darwin

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bhassan89/localshell/internal/policy"
)

// SystemReadOnly are macOS paths every program needs to start: the dynamic
// linker cache, system libraries and frameworks, and the base tools. They
// play the role of the Linux baseline (/usr, /lib) that OpenShell adds.
var SystemReadOnly = []string{
	"/System",
	"/usr/lib",
	"/usr/libexec",
	"/usr/share",
	"/usr/bin",
	"/usr/sbin",
	"/bin",
	"/sbin",
	"/private/var/db/dyld",
	"/private/var/db/timezone",
	"/dev/urandom",
	"/dev/random",
	"/dev/zero",
}

// SystemReadWrite are device files programs open for writing.
var SystemReadWrite = []string{"/dev/null", "/dev/tty", "/dev/dtracehelper"}

// Mach services that libSystem uses for user and group lookups, logging and
// notifications. Everything else is denied, including LaunchServices (which
// could start a program outside the sandbox) and mDNSResponder (DNS, which
// would be a side channel past the proxy).
var machServices = []string{
	"com.apple.system.opendirectoryd.libinfo",
	"com.apple.system.opendirectoryd.membership",
	"com.apple.system.notification_center",
	"com.apple.system.logger",
	"com.apple.logd",
	"com.apple.diagnosticd",
	"com.apple.trustd",
	"com.apple.trustd.agent",
	"com.apple.SecurityServer",
	"com.apple.ocspd",
}

// Resolved is a path after symlink resolution, as Seatbelt matches real paths.
type Resolved struct {
	Listed string
	Real   string
}

// Plan is what the profile will grant.
type Plan struct {
	ReadOnly  []Resolved
	ReadWrite []Resolved
	// Skipped lists paths that do not exist here (OpenShell skips them too).
	Skipped []string
}

// NewPlan resolves the effective filesystem access. Like OpenShell it skips
// missing paths and fails when none of the listed paths can be applied.
func NewPlan(fs policy.EffectiveFS, workdir string) (Plan, error) {
	var p Plan
	resolve := func(list []string) []Resolved {
		var out []Resolved
		for _, s := range list {
			real, err := filepath.EvalSymlinks(s)
			if err != nil {
				p.Skipped = append(p.Skipped, s)
				continue
			}
			out = append(out, Resolved{Listed: s, Real: real})
		}
		return out
	}
	p.ReadOnly = resolve(fs.ReadOnly)
	p.ReadWrite = resolve(fs.ReadWrite)
	if len(fs.ReadOnly)+len(fs.ReadWrite) > 0 && len(p.ReadOnly)+len(p.ReadWrite) == 0 {
		return p, fmt.Errorf("none of the filesystem paths in the policy exist on this machine: %s", strings.Join(p.Skipped, " "))
	}
	return p, nil
}

// Profile renders the SBPL profile. Everything is denied unless allowed:
// reads of the listed and system paths, writes of read_write paths, and
// outbound TCP to the proxy port on loopback. File metadata (stat) is
// readable everywhere so path lookups work; file contents and directory
// listings are not.
func Profile(p Plan, proxyPort int) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("(version 1)")
	w("(deny default)")
	w("(allow process-exec process-fork)")
	w("(allow signal (target same-sandbox))")
	w("(allow process-info* (target same-sandbox))")
	w("(allow sysctl-read)")
	w("(allow file-read-metadata)")
	w("(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata (ipc-posix-name \"apple.shm.notification_center\"))")
	w("(allow mach-lookup")
	for _, s := range machServices {
		w("  (global-name %s)", quote(s))
	}
	w(")")

	ro := append([]string{}, SystemReadOnly...)
	for _, r := range p.ReadOnly {
		ro = append(ro, r.Real)
	}
	var rw []string
	rw = append(rw, SystemReadWrite...)
	for _, r := range p.ReadWrite {
		rw = append(rw, r.Real)
	}
	w("(allow file-read* file-map-executable")
	w("  (literal \"/\")") // dyld reads the root directory at startup
	for _, s := range uniq(append(ro, rw...)) {
		w("  %s", pathFilter(s))
	}
	w(")")
	w("(allow file-write* file-ioctl")
	for _, s := range uniq(rw) {
		w("  %s", pathFilter(s))
	}
	w(")")
	w("(allow file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))")
	w("(allow file-read* file-write* (regex #\"^/dev/ttys[0-9]+$\"))")
	w("(allow network-outbound (remote ip \"localhost:%d\"))", proxyPort)
	return b.String()
}

// pathFilter allows a directory and everything under it, or a single file.
func pathFilter(s string) string {
	if fi, err := os.Stat(s); err == nil && !fi.IsDir() {
		return "(literal " + quote(s) + ")"
	}
	return "(subpath " + quote(s) + ")"
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func uniq(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}
