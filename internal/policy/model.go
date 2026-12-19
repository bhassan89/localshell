package policy

import (
	"net/netip"
	"strconv"
	"strings"
)

// Policy is a validated, normalised OpenShell policy (schema version 1),
// restricted to what localshell enforces.
type Policy struct {
	Filesystem Filesystem
	Landlock   Landlock
	Process    Process
	// Rules keep the order they appear in the file.
	Rules []Rule
	// Dropped lists endpoints removed by --l4-only, for reporting.
	Dropped []DroppedEndpoint
	// Warnings are non-fatal findings: dropped endpoints, behaviour that
	// differs from OpenShell, entries that can never match.
	Warnings []string
}

// Filesystem is filesystem_policy with defaults applied.
type Filesystem struct {
	// Present is false when the policy has no filesystem_policy section.
	Present        bool
	IncludeWorkdir bool
	ReadOnly       []string
	ReadWrite      []string
}

// Compatibility is landlock.compatibility.
type Compatibility string

const (
	BestEffort      Compatibility = "best_effort"
	HardRequirement Compatibility = "hard_requirement"
)

type Landlock struct {
	Compatibility Compatibility
}

// Process is process.run_as_user / run_as_group. Empty means "driver
// default", which for localshell is the invoking user.
type Process struct {
	RunAsUser  string
	RunAsGroup string
}

type Rule struct {
	Key       string
	Name      string // display name, defaults to Key
	Endpoints []Endpoint
	Binaries  []string // path globs
}

// HostKind says how an endpoint's destination is written.
type HostKind int

const (
	HostExact    HostKind = iota // api.example.com
	HostIP                       // 203.0.113.7
	HostWildcard                 // *.example.com, **.example.com
	HostNone                     // no host, allowed_ips only
)

func (k HostKind) String() string {
	switch k {
	case HostExact:
		return "exact"
	case HostIP:
		return "ip"
	case HostWildcard:
		return "wildcard"
	default:
		return "hostless"
	}
}

type Endpoint struct {
	Index      int    // position in the rule's endpoints list in the file
	Host       string // lower-cased; empty for HostNone
	Kind       HostKind
	IP         netip.Addr // for HostIP
	Ports      []int
	AllowedIPs []netip.Prefix
	Protocol   string // "" or "tcp"
	TLSSkip    bool
	// BlocksAll is set when an allowed_ips entry overlaps a range that is
	// never reachable. OpenShell treats such an endpoint in a complete policy
	// as blocking every connection; so does localshell.
	BlocksAll bool
}

// DroppedEndpoint records an endpoint removed by --l4-only.
type DroppedEndpoint struct {
	Rule   string
	Index  int
	Dest   string
	Fields []string
}

// Dest renders host:ports for messages.
func (e Endpoint) Dest() string {
	h := e.Host
	if e.Kind == HostNone {
		h = "*"
	}
	if e.Kind == HostIP && e.IP.Is6() {
		h = "[" + h + "]"
	}
	return h + ":" + joinPorts(e.Ports)
}

func joinPorts(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	if len(s) == 1 {
		return s[0]
	}
	return "{" + strings.Join(s, ",") + "}"
}

func (e Endpoint) hasPort(p int) bool {
	for _, x := range e.Ports {
		if x == p {
			return true
		}
	}
	return false
}
