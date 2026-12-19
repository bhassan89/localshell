package main

import (
	"fmt"
	"io"
	"os"

	"github.com/bhassan89/localshell/internal/identity"
	"github.com/bhassan89/localshell/internal/sandbox/darwin"
)

func run(o runOpts, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	s, err := newSession(o, identity.NewSystem(), stderr)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	if err := darwin.CheckIdentity(s.pol.Process.RunAsUser, s.pol.Process.RunAsGroup); err != nil {
		return 0, err
	}
	plan, err := darwin.NewPlan(s.pol.Effective(o.workdir), o.workdir)
	if err != nil {
		return 0, err
	}
	for _, p := range plan.Skipped {
		fmt.Fprintf(stderr, "localshell: skipping %s (not present on this machine)\n", p)
	}
	prot, err := darwin.ProtectedPaths(o.policyPath, o.auditLog)
	if err != nil {
		return 0, fmt.Errorf("protecting policy and audit files: %w", err)
	}
	plan.Protected = prot
	profile := darwin.Profile(plan, int(s.proxy.Addr().Port()))
	cmd, err := darwin.Command(profile, o.argv, proxyEnv(os.Environ(), int(s.proxy.Addr().Port())))
	if err != nil {
		return 0, err
	}
	cmd.Dir = o.workdir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return s.wait(cmd)
}
