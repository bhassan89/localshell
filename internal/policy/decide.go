package policy

import (
	"fmt"
	"net/netip"
	"strings"
)

// Binary is one process in the chain that opened a connection.
type Binary struct {
	// Path is the real path of the executable, symlinks resolved.
	Path string
	// Changed is set when the file's sha256 differs from the hash recorded
	// the first time this path took part in a connection.
	Changed bool
}

// Conn describes a connection attempt.
type Conn struct {
	// Binaries is the connecting process first, then its ancestors up to the
	// sandbox root.
	Binaries []Binary
	// Host is the requested hostname, lower case. Empty when the client asked
	// for an IP address.
	Host string
	// IP is the resolved (or requested) address. When it is not set, only
	// the binary, host and port are checked: the proxy uses this to refuse
	// before resolving names it would never connect to.
	IP   netip.Addr
	Port int
}

// Decision codes, as in OpenShell's proxy error bodies.
const (
	CodePolicyDenied = "policy_denied"
	CodeSSRFDenied   = "ssrf_denied"
)

type Decision struct {
	Allow bool
	// Rule is the key of the rule that allowed the connection, or the rule
	// the denial is about when there is one.
	Rule     string
	RuleName string
	// Endpoint is the matching endpoint, rendered host:port.
	Endpoint string
	// Binary is the chain entry that matched the rule.
	Binary string
	Code   string
	Reason string
	// AddressChecked is false when Conn.IP was not set.
	AddressChecked bool
}

type candidate struct {
	rule   *Rule
	ep     *Endpoint
	binary string
}

// Decide applies the policy to a connection. It is a pure function of the
// policy and its argument.
func (p *Policy) Decide(c Conn) Decision {
	d := Decision{Code: CodePolicyDenied, AddressChecked: c.IP.IsValid()}
	if len(c.Binaries) == 0 {
		d.Reason = "process identity unknown"
		return d
	}
	for _, b := range c.Binaries {
		if b.Changed {
			d.Reason = fmt.Sprintf("executable %s changed since it was first used (sha256 mismatch)", b.Path)
			return d
		}
	}
	host := strings.TrimSuffix(strings.ToLower(c.Host), ".")
	ip := c.IP
	if ip.IsValid() {
		ip = NormalizeAddr(ip)
	}
	if a, err := netip.ParseAddr(host); err == nil {
		a = NormalizeAddr(a)
		if ip.IsValid() && ip != a {
			d.Reason = fmt.Sprintf("requested address %s does not match %s", a, ip)
			return d
		}
		ip, host = a, ""
		d.AddressChecked = true
	}
	dest := destString(host, ip, c.Port)
	if ip.IsValid() && NeverAllowed(ip) {
		d.Code = CodeSSRFDenied
		d.Reason = fmt.Sprintf("%s is a loopback, link-local or unspecified address, which no policy can allow", ip)
		return d
	}

	var cands []candidate
	var binaryMiss *Rule
	for i := range p.Rules {
		r := &p.Rules[i]
		var hostMatches []*Endpoint
		for j := range r.Endpoints {
			e := &r.Endpoints[j]
			if e.hasPort(c.Port) && e.matchesDest(host, ip) {
				hostMatches = append(hostMatches, e)
			}
		}
		if len(hostMatches) == 0 {
			continue
		}
		bin, ok := r.matchBinary(c.Binaries)
		if !ok {
			if binaryMiss == nil {
				binaryMiss = r
			}
			continue
		}
		for _, e := range hostMatches {
			cands = append(cands, candidate{rule: r, ep: e, binary: bin})
		}
	}
	if len(cands) == 0 {
		if binaryMiss != nil {
			d.Rule, d.RuleName = binaryMiss.Key, binaryMiss.Name
			d.Reason = fmt.Sprintf("binary '%s' not allowed in policy '%s' (ancestors: [%s])",
				c.Binaries[0].Path, binaryMiss.Name, ancestors(c.Binaries))
			return d
		}
		d.Reason = fmt.Sprintf("no rule allows %s", dest)
		return d
	}

	// Settings come from the most specific endpoint: exact host or IP, then
	// wildcard, then hostless.
	best := 0
	for _, cd := range cands {
		best = max(best, specificity(cd.ep.Kind))
	}
	var top []candidate
	for _, cd := range cands {
		if specificity(cd.ep.Kind) == best {
			top = append(top, cd)
		}
	}

	if !ip.IsValid() {
		cd := top[0]
		return Decision{Allow: true, Rule: cd.rule.Key, RuleName: cd.rule.Name, Endpoint: cd.ep.Dest(),
			Binary: cd.binary, Reason: "host, port and binary match; address checks happen after DNS resolution"}
	}
	var firstFail string
	var failRule *candidate
	for i, cd := range top {
		if why := cd.ep.addressProblem(ip, c.Port); why != "" {
			if firstFail == "" {
				firstFail, failRule = why, &top[i]
			}
			continue
		}
		return Decision{Allow: true, Rule: cd.rule.Key, RuleName: cd.rule.Name, Endpoint: cd.ep.Dest(),
			Binary: cd.binary, AddressChecked: true,
			Reason: fmt.Sprintf("allowed by %s (%s) for %s", cd.rule.Name, cd.ep.Dest(), cd.binary)}
	}
	d.Code = CodeSSRFDenied
	d.Rule, d.RuleName, d.Endpoint = failRule.rule.Key, failRule.rule.Name, failRule.ep.Dest()
	d.Reason = firstFail
	return d
}

func specificity(k HostKind) int {
	switch k {
	case HostExact, HostIP:
		return 3
	case HostWildcard:
		return 2
	default:
		return 1
	}
}

func (e *Endpoint) matchesDest(host string, ip netip.Addr) bool {
	switch e.Kind {
	case HostExact:
		return host != "" && host == e.Host
	case HostWildcard:
		return host != "" && MatchHost(e.Host, host)
	case HostIP:
		return host == "" && ip.IsValid() && ip == e.IP
	default: // hostless: any destination, constrained by allowed_ips
		return true
	}
}

// addressProblem returns why ip may not be reached through this endpoint,
// or "" when it may.
func (e *Endpoint) addressProblem(ip netip.Addr, port int) string {
	if e.BlocksAll {
		return fmt.Sprintf("endpoint %s has an allowed_ips entry that overlaps a blocked range, so it blocks every connection", e.Dest())
	}
	if (e.Kind == HostExact || e.Kind == HostIP || len(e.AllowedIPs) > 0) && controlPlanePorts[port] {
		return fmt.Sprintf("port %d is a Kubernetes or etcd control-plane port, blocked for endpoint %s", port, e.Dest())
	}
	if len(e.AllowedIPs) > 0 {
		for _, p := range e.AllowedIPs {
			if p.Contains(ip) {
				return ""
			}
		}
		return fmt.Sprintf("%s is not in allowed_ips of endpoint %s", ip, e.Dest())
	}
	if (e.Kind == HostWildcard || e.Kind == HostNone) && IsPrivate(ip) {
		return fmt.Sprintf("%s is a private address; wildcard endpoint %s reaches private addresses only through allowed_ips", ip, e.Dest())
	}
	return ""
}

// matchBinary returns the first process in the chain (the connecting
// process, then its ancestors) that matches one of the rule's binaries.
func (r *Rule) matchBinary(chain []Binary) (string, bool) {
	for _, b := range chain {
		for _, pat := range r.Binaries {
			if MatchBinary(pat, b.Path) {
				return b.Path, true
			}
		}
	}
	return "", false
}

func ancestors(chain []Binary) string {
	var s []string
	for _, b := range chain[1:] {
		s = append(s, b.Path)
	}
	return strings.Join(s, ", ")
}

func destString(host string, ip netip.Addr, port int) string {
	switch {
	case host != "":
		return fmt.Sprintf("%s:%d", host, port)
	case ip.IsValid():
		return netip.AddrPortFrom(ip, uint16(port)).String()
	default:
		return fmt.Sprintf("?:%d", port)
	}
}
