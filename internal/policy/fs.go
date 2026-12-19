package policy

// Baseline paths OpenShell adds when the effective policy has at least one
// network rule (default-policy.mdx, "Baseline Filesystem Paths").
var (
	BaselineReadOnly  = []string{"/usr", "/lib", "/etc", "/app", "/var/log", "/proc", "/dev/urandom"}
	BaselineReadWrite = []string{"/tmp", "/dev/null"}
)

// EffectiveFS is the filesystem access a sandbox gets: the listed paths, the
// working directory when include_workdir is on, and the baseline paths when
// the policy has network rules. Paths that do not exist are left in; the
// sandbox backends skip them, as OpenShell does.
type EffectiveFS struct {
	ReadOnly  []string
	ReadWrite []string
	// Baseline lists the paths that were added from the baseline.
	Baseline []string
}

// Effective computes the filesystem access for a working directory.
func (p *Policy) Effective(workdir string) EffectiveFS {
	var out EffectiveFS
	listed := map[string]bool{}
	for _, s := range p.Filesystem.ReadOnly {
		listed[s] = true
	}
	for _, s := range p.Filesystem.ReadWrite {
		listed[s] = true
	}
	out.ReadOnly = append(out.ReadOnly, p.Filesystem.ReadOnly...)
	out.ReadWrite = append(out.ReadWrite, p.Filesystem.ReadWrite...)
	if p.Filesystem.IncludeWorkdir && workdir != "" && !listed[workdir] {
		out.ReadWrite = append(out.ReadWrite, workdir)
		listed[workdir] = true
	}
	if len(p.Rules) > 0 {
		for _, s := range BaselineReadOnly {
			if !listed[s] {
				out.ReadOnly = append(out.ReadOnly, s)
				out.Baseline = append(out.Baseline, s)
				listed[s] = true
			}
		}
		for _, s := range BaselineReadWrite {
			if !listed[s] {
				out.ReadWrite = append(out.ReadWrite, s)
				out.Baseline = append(out.Baseline, s)
				listed[s] = true
			}
		}
	}
	return out
}

// WithNetwork returns a copy of p with the network rules, dropped endpoints
// and warnings of next. It is used on hot reload, where only network rules
// are live; filesystem, landlock and process settings stay as they were at
// startup.
func (p *Policy) WithNetwork(next *Policy) *Policy {
	cp := *p
	cp.Rules = next.Rules
	cp.Dropped = next.Dropped
	cp.Warnings = next.Warnings
	return &cp
}

// StartupFieldsDiffer reports whether filesystem, landlock or process
// settings differ between two policies.
func StartupFieldsDiffer(a, b *Policy) bool {
	if a.Landlock != b.Landlock || a.Process != b.Process {
		return true
	}
	fa, fb := a.Filesystem, b.Filesystem
	return fa.Present != fb.Present || fa.IncludeWorkdir != fb.IncludeWorkdir ||
		!equalStrings(fa.ReadOnly, fb.ReadOnly) || !equalStrings(fa.ReadWrite, fb.ReadWrite)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
