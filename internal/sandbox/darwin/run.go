package darwin

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
)

// SandboxExec is Apple's Seatbelt launcher. It is marked deprecated in its
// man page but still ships with macOS and is what Apple's own tools use.
const SandboxExec = "/usr/bin/sandbox-exec"

// ErrNoSandboxExec is returned when sandbox-exec is missing. localshell then
// refuses to run in either landlock mode: without Seatbelt, nothing stops
// the command from bypassing the proxy.
var ErrNoSandboxExec = errors.New("sandbox-exec not found; localshell cannot confine commands without it")

// Command builds the sandboxed command. env should already contain the proxy
// variables.
func Command(profile string, argv []string, env []string) (*exec.Cmd, error) {
	if _, err := os.Stat(SandboxExec); err != nil {
		return nil, ErrNoSandboxExec
	}
	cmd := exec.Command(SandboxExec, append([]string{"-p", profile}, argv...)...)
	cmd.Env = env
	return cmd, nil
}

// CheckIdentity enforces process.run_as_user / run_as_group: localshell runs
// the command as the invoking user, so any other value is refused unless
// localshell itself runs as root (not implemented for v0.1, also refused).
func CheckIdentity(user, group string) error {
	check := func(v, cur string, what string) error {
		if v == "" || v == cur {
			return nil
		}
		return errors.New("process." + what + "=" + strconv.Quote(v) + " is not supported on macOS: localshell runs the command as the current user (" + cur + ")")
	}
	if err := check(user, strconv.Itoa(os.Getuid()), "run_as_user"); err != nil {
		return err
	}
	return check(group, strconv.Itoa(os.Getgid()), "run_as_group")
}
