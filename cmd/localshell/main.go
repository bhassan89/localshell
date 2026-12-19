// Command localshell runs a command under an OpenShell-format sandbox policy
// using the operating system's own isolation, with no gateway or container.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/bhassan89/localshell/internal/policy"
)

func main() {
	os.Exit(cli(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

const usage = `usage:
  localshell run --policy p.yaml [--workdir dir] [--audit-log file] [--l4-only] -- cmd [args...]
  localshell check [--l4-only] [--workdir dir] p.yaml
  localshell explain p.yaml --binary /usr/bin/curl [--ancestor /bin/sh ...] --host api.github.com --port 443 [--ip 1.2.3.4]
  localshell version
`

func cli(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdin, stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "explain":
		return cmdExplain(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintln(stdout, "localshell", version())
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n%s", args[0], usage)
	return 2
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		return bi.Main.Version
	}
	return "(devel)"
}

// parseInterspersed lets flags and positional arguments mix, so
// `check p.yaml --l4-only` works like `check --l4-only p.yaml`.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	l4 := fs.Bool("l4-only", false, "drop endpoints that need request inspection instead of refusing the policy")
	workdir := fs.String("workdir", "", "working directory to show for include_workdir")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	p, err := policy.LoadFile(pos[0], policy.Options{L4Only: *l4})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pos[0], err)
		return 1
	}
	fmt.Fprintf(stdout, "%s: ok\n", pos[0])
	p.WriteSummary(stdout, *workdir)
	return 0
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func cmdExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	l4 := fs.Bool("l4-only", false, "drop endpoints that need request inspection")
	binary := fs.String("binary", "", "real path of the executable that connects")
	var anc multi
	fs.Var(&anc, "ancestor", "an ancestor executable, nearest first (repeatable)")
	host := fs.String("host", "", "destination hostname or IP")
	port := fs.Int("port", 0, "destination port")
	ipFlag := fs.String("ip", "", "resolved address to check (optional)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 || *binary == "" || *host == "" || *port == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	p, err := policy.LoadFile(pos[0], policy.Options{L4Only: *l4})
	if err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", pos[0], err)
		return 1
	}
	c := policy.Conn{Host: *host, Port: *port, Binaries: []policy.Binary{{Path: *binary}}}
	for _, a := range anc {
		c.Binaries = append(c.Binaries, policy.Binary{Path: a})
	}
	if *ipFlag != "" {
		a, err := netip.ParseAddr(*ipFlag)
		if err != nil {
			fmt.Fprintf(stderr, "bad --ip: %v\n", err)
			return 2
		}
		c.IP = a
	}
	d := p.Decide(c)
	verdict := "deny"
	if d.Allow {
		verdict = "allow"
	}
	fmt.Fprintf(stdout, "decision: %s\n", verdict)
	if d.Rule != "" {
		fmt.Fprintf(stdout, "rule:     %s\n", d.Rule)
	}
	if d.Endpoint != "" {
		fmt.Fprintf(stdout, "endpoint: %s\n", d.Endpoint)
	}
	if !d.Allow {
		fmt.Fprintf(stdout, "code:     %s\n", d.Code)
	}
	fmt.Fprintf(stdout, "reason:   %s\n", d.Reason)
	if d.Allow && !d.AddressChecked {
		fmt.Fprintln(stdout, "note:     pass --ip to check address rules (private ranges, allowed_ips, blocked ports)")
	}
	if !d.Allow {
		return 3
	}
	return 0
}

type runOpts struct {
	policyPath string
	workdir    string
	auditLog   string
	l4         bool
	argv       []string
}

func cmdRun(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o runOpts
	fs.StringVar(&o.policyPath, "policy", "", "policy file (required)")
	fs.StringVar(&o.workdir, "workdir", "", "working directory (default: current directory)")
	fs.StringVar(&o.auditLog, "audit-log", "", "append JSON lines decisions to this file")
	fs.BoolVar(&o.l4, "l4-only", false, "drop endpoints that need request inspection instead of refusing the policy")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	o.argv = fs.Args()
	if o.policyPath == "" || len(o.argv) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if o.workdir == "" {
		o.workdir, _ = os.Getwd()
	}
	wd, err := filepath.Abs(o.workdir)
	if err == nil {
		wd, err = filepath.EvalSymlinks(wd)
	}
	if err != nil {
		fmt.Fprintf(stderr, "localshell: workdir: %v\n", err)
		return 1
	}
	o.workdir = wd
	code, err := run(o, stdin, stdout, stderr)
	if err != nil {
		var pe *policy.Error
		if errors.As(err, &pe) {
			fmt.Fprintf(stderr, "localshell: %s: %v\n", o.policyPath, err)
		} else {
			fmt.Fprintf(stderr, "localshell: %v\n", err)
		}
		return 1
	}
	return code
}
