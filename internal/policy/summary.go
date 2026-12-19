package policy

import (
	"fmt"
	"io"
	"strings"
)

// WriteSummary prints the normalised policy for `localshell check`.
func (p *Policy) WriteSummary(w io.Writer, workdir string) {
	fs := p.Effective(workdir)
	fmt.Fprintln(w, "schema: OpenShell policy version 1")
	fmt.Fprintln(w, "filesystem:")
	if !p.Filesystem.Present {
		fmt.Fprintln(w, "  (no filesystem_policy section: include_workdir defaults to true)")
	}
	fmt.Fprintf(w, "  include_workdir: %v\n", p.Filesystem.IncludeWorkdir)
	fmt.Fprintf(w, "  read_only:  %s\n", list(p.Filesystem.ReadOnly))
	fmt.Fprintf(w, "  read_write: %s\n", list(p.Filesystem.ReadWrite))
	if len(fs.Baseline) > 0 {
		fmt.Fprintf(w, "  baseline added (policy has network rules): %s\n", list(fs.Baseline))
	}
	fmt.Fprintf(w, "landlock: %s\n", p.Landlock.Compatibility)
	fmt.Fprintf(w, "process: user=%s group=%s\n", orDefault(p.Process.RunAsUser), orDefault(p.Process.RunAsGroup))
	fmt.Fprintf(w, "network rules: %d (everything else is denied)\n", len(p.Rules))
	for _, r := range p.Rules {
		if r.Name != r.Key {
			fmt.Fprintf(w, "  %s (%s)\n", r.Key, r.Name)
		} else {
			fmt.Fprintf(w, "  %s\n", r.Key)
		}
		fmt.Fprintf(w, "    binaries: %s\n", list(r.Binaries))
		if len(r.Endpoints) == 0 {
			fmt.Fprintln(w, "    endpoints: none")
		}
		for _, e := range r.Endpoints {
			fmt.Fprintf(w, "    endpoint: %s  %s\n", e.Dest(), endpointNotes(e))
		}
	}
	if len(p.Warnings) > 0 {
		fmt.Fprintln(w, "warnings:")
		for _, s := range p.Warnings {
			fmt.Fprintf(w, "  - %s\n", s)
		}
	}
}

func endpointNotes(e Endpoint) string {
	notes := []string{e.Kind.String()}
	if e.Protocol != "" {
		notes = append(notes, "protocol="+e.Protocol)
	}
	if e.TLSSkip {
		notes = append(notes, "tls=skip")
	}
	if len(e.AllowedIPs) > 0 {
		var s []string
		for _, p := range e.AllowedIPs {
			s = append(s, p.String())
		}
		notes = append(notes, "allowed_ips="+strings.Join(s, ","))
	}
	switch {
	case e.BlocksAll:
		notes = append(notes, "blocks every connection")
	case e.Kind == HostWildcard && len(e.AllowedIPs) == 0:
		notes = append(notes, "public addresses only")
	}
	return "[" + strings.Join(notes, " ") + "]"
}

func list(s []string) string {
	if len(s) == 0 {
		return "(none)"
	}
	return strings.Join(s, " ")
}

func orDefault(s string) string {
	if s == "" {
		return "default"
	}
	return s
}
