package main

import (
	"fmt"
	"io"
	"os"

	"github.com/bhassan89/localshell/internal/identity"
	sandbox "github.com/bhassan89/localshell/internal/sandbox/linux"
)

func run(o runOpts, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	s, err := newSession(o, identity.NewSystem(), stderr)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	if err := sandbox.CheckIdentity(s.pol.Process.RunAsUser, s.pol.Process.RunAsGroup); err != nil {
		return 0, err
	}
	port := int(s.proxy.Addr().Port())
	plan, err := sandbox.NewPlan(s.pol.Effective(o.workdir), sandbox.ABI(), port, s.pol.Landlock.Compatibility)
	if err != nil {
		return 0, err
	}
	for _, p := range plan.Skipped {
		fmt.Fprintf(stderr, "localshell: skipping %s (not present on this machine)\n", p)
	}
	for _, d := range plan.Degraded {
		fmt.Fprintf(stderr, "localshell: warning: %s\n", d)
	}
	cmd, err := sandbox.Command(plan, o.argv, proxyEnv(os.Environ(), port))
	if err != nil {
		return 0, err
	}
	cmd.Dir = o.workdir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return s.wait(cmd)
}
