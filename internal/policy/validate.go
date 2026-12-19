package policy

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxPathBytes      = 4096
	maxPaths          = 256
	maxMiddlewares    = 10
	maxMiddlewareHost = 32
	maxUID            = 4294967294
)

// UnsupportedMessage is appended to every unsupported-field error.
const UnsupportedMessage = "localshell v0.1 does not inspect requests; this rule would be broader here than under OpenShell"

var requestProtocols = map[string]bool{"rest": true, "websocket": true, "graphql": true, "mcp": true, "json-rpc": true}

type validator struct {
	opts     Options
	problems []string
	warnings []string
	dropped  []DroppedEndpoint
}

func (v *validator) errf(line int, path, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if line > 0 {
		v.problems = append(v.problems, fmt.Sprintf("line %d: %s: %s", line, path, msg))
		return
	}
	v.problems = append(v.problems, fmt.Sprintf("%s: %s", path, msg))
}

func (v *validator) warnf(format string, args ...any) {
	v.warnings = append(v.warnings, fmt.Sprintf(format, args...))
}

func validate(raw *rawPolicy, ruleKeys, mwKeys []string, opts Options) (*Policy, error) {
	v := &validator{opts: opts}
	p := &Policy{}

	if !raw.Version.Set {
		v.errf(0, "version", "required")
	} else if raw.Version.V != 1 {
		v.errf(raw.Version.Line, "version", "must be 1, got %d", raw.Version.V)
	}

	p.Filesystem = v.filesystem(raw.FilesystemPolicy)
	p.Landlock = v.landlock(raw.Landlock)
	p.Process = v.process(raw.Process)

	mws := v.middlewares(raw.NetworkMiddlewares, mwKeys)
	v.overlapConsistency(raw.NetworkPolicies, ruleKeys)
	for _, key := range ruleKeys {
		r, ok := raw.NetworkPolicies[key]
		if !ok {
			continue
		}
		if rule, ok := v.rule(key, r, mws); ok {
			p.Rules = append(p.Rules, rule)
		}
	}

	if len(v.problems) > 0 {
		return nil, &Error{Problems: v.problems}
	}
	p.Dropped = v.dropped
	p.Warnings = v.warnings
	return p, nil
}

func (v *validator) filesystem(raw *rawFilesystem) Filesystem {
	if raw == nil {
		return Filesystem{IncludeWorkdir: true}
	}
	fs := Filesystem{Present: true, IncludeWorkdir: raw.IncludeWorkdir.V}
	total := 0
	check := func(list []yStr, field string, rw bool) []string {
		var out []string
		seen := map[string]bool{}
		for i, s := range list {
			total++
			path := fmt.Sprintf("filesystem_policy.%s[%d]", field, i)
			p := s.V
			switch {
			case p == "":
				v.errf(s.Line, path, "path is empty")
				continue
			case strings.IndexByte(p, 0) >= 0:
				v.errf(s.Line, path, "path contains a NUL byte")
				continue
			case !strings.HasPrefix(p, "/"):
				v.errf(s.Line, path, "path %q is not absolute", p)
				continue
			case len(p) > maxPathBytes:
				v.errf(s.Line, path, "path is longer than %d bytes", maxPathBytes)
				continue
			case hasDotDot(p):
				v.errf(s.Line, path, "path %q contains ..", p)
				continue
			}
			clean := cleanPath(p)
			if rw && clean == "/" {
				v.errf(s.Line, path, "read_write cannot contain /")
				continue
			}
			if !seen[clean] {
				seen[clean] = true
				out = append(out, clean)
			}
		}
		return out
	}
	fs.ReadOnly = check(raw.ReadOnly, "read_only", false)
	fs.ReadWrite = check(raw.ReadWrite, "read_write", true)
	if total > maxPaths {
		v.errf(0, "filesystem_policy", "lists %d paths, the limit is %d", total, maxPaths)
	}
	return fs
}

func hasDotDot(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// cleanPath removes duplicate and trailing slashes and "." segments. ".." is
// rejected before this is called.
func cleanPath(p string) string {
	var segs []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			segs = append(segs, s)
		}
	}
	return "/" + strings.Join(segs, "/")
}

func (v *validator) landlock(raw *rawLandlock) Landlock {
	l := Landlock{Compatibility: BestEffort}
	if raw == nil || !raw.Compatibility.Set {
		return l
	}
	switch c := Compatibility(raw.Compatibility.V); c {
	case BestEffort, HardRequirement:
		l.Compatibility = c
	default:
		v.errf(raw.Compatibility.Line, "landlock.compatibility", "must be best_effort or hard_requirement, got %q", raw.Compatibility.V)
	}
	return l
}

func (v *validator) process(raw *rawProcess) Process {
	var p Process
	if raw == nil {
		return p
	}
	p.RunAsUser = v.identity(raw.RunAsUser, "process.run_as_user")
	p.RunAsGroup = v.identity(raw.RunAsGroup, "process.run_as_group")
	return p
}

func (v *validator) identity(s yStr, path string) string {
	if !s.Set {
		return ""
	}
	if s.V == "sandbox" {
		return s.V
	}
	if s.V == "" || strings.TrimLeft(s.V, "0123456789") != "" {
		v.errf(s.Line, path, "must be \"sandbox\" or a numeric id, got %q", s.V)
		return ""
	}
	n, err := strconv.ParseUint(s.V, 10, 64)
	if err != nil || n < 1 || n > maxUID {
		v.errf(s.Line, path, "numeric id must be from 1 through %d (root is not allowed), got %s", maxUID, s.V)
		return ""
	}
	return strconv.FormatUint(n, 10)
}

// middleware is the part of network_middlewares that --l4-only needs.
type middleware struct {
	key      string
	include  []string
	exclude  []string
	failOpen bool
}

func (v *validator) middlewares(raw map[string]rawMiddleware, keys []string) []middleware {
	if len(raw) > maxMiddlewares {
		v.errf(0, "network_middlewares", "has %d entries, the limit is %d", len(raw), maxMiddlewares)
	}
	var out []middleware
	orders := map[int64]string{}
	for _, key := range keys {
		m, ok := raw[key]
		if !ok {
			continue
		}
		path := "network_middlewares." + key
		if !m.Middleware.Set || m.Middleware.V == "" {
			v.errf(0, path+".middleware", "required")
		}
		mw := middleware{key: key}
		if m.Endpoints == nil || len(m.Endpoints.Include) == 0 {
			v.errf(0, path+".endpoints.include", "required")
		} else {
			mw.include = v.middlewareHosts(m.Endpoints.Include, path+".endpoints.include")
			mw.exclude = v.middlewareHosts(m.Endpoints.Exclude, path+".endpoints.exclude")
		}
		if other, dup := orders[m.Order.V]; dup {
			v.errf(m.Order.Line, path+".order", "order %d is already used by %q", m.Order.V, other)
		}
		orders[m.Order.V] = key
		if m.OnError.Set {
			switch m.OnError.V {
			case "fail_closed":
			case "fail_open":
				mw.failOpen = true
			default:
				v.errf(m.OnError.Line, path+".on_error", "must be fail_closed or fail_open, got %q", m.OnError.V)
			}
		}
		if !v.opts.L4Only {
			v.errf(0, path, "network_middlewares are not supported: %s (use --l4-only to drop the endpoints this middleware applies to)", UnsupportedMessage)
		}
		out = append(out, mw)
	}
	return out
}

func (v *validator) middlewareHosts(list []yStr, path string) []string {
	if len(list) > maxMiddlewareHost {
		v.errf(0, path, "has %d patterns, the limit is %d", len(list), maxMiddlewareHost)
	}
	var out []string
	for i, s := range list {
		p := fmt.Sprintf("%s[%d]", path, i)
		if strings.HasPrefix(s.V, "[") {
			v.errf(s.Line, p, "IPv6 address must not use brackets")
			continue
		}
		if _, err := netip.ParseAddr(s.V); err == nil {
			out = append(out, strings.ToLower(s.V))
			continue
		}
		if strings.Contains(s.V, ":") {
			v.errf(s.Line, p, "host pattern %q must not include a port", s.V)
			continue
		}
		if _, _, err := parseHostPattern(s.V); err != nil {
			v.errf(s.Line, p, "%v", err)
			continue
		}
		out = append(out, strings.ToLower(s.V))
	}
	return out
}

// appliesTo reports whether middleware could run on traffic to an endpoint.
// It errs towards "yes": wildcard and hostless endpoints are treated as
// overlapping any middleware.
func (m middleware) appliesTo(e Endpoint) bool {
	if e.Kind == HostWildcard || e.Kind == HostNone {
		return true
	}
	for _, x := range m.exclude {
		if hostPatternMatches(x, e.Host) {
			return false
		}
	}
	for _, in := range m.include {
		if hostPatternMatches(in, e.Host) {
			return true
		}
	}
	return false
}

func hostPatternMatches(pattern, host string) bool {
	if strings.Contains(pattern, "*") {
		return MatchHost(pattern, host)
	}
	return strings.EqualFold(pattern, host)
}

func (v *validator) rule(key string, r rawRule, mws []middleware) (Rule, bool) {
	path := "network_policies." + key
	ok := true
	if key == "" {
		v.errf(0, path, "rule key is empty")
		ok = false
	}
	if strings.HasPrefix(key, "_provider_") {
		v.errf(0, path, "rule keys starting with _provider_ are reserved for provider rules")
		ok = false
	}
	rule := Rule{Key: key, Name: key}
	if r.Name.Set {
		if r.Name.V == "" {
			v.errf(r.Name.Line, path+".name", "name is empty")
		}
		rule.Name = r.Name.V
	}
	for i, b := range r.Binaries {
		bp := fmt.Sprintf("%s.binaries[%d].path", path, i)
		switch {
		case !b.Path.Set || b.Path.V == "":
			v.errf(b.Path.Line, bp, "required")
		case !strings.HasPrefix(b.Path.V, "/"):
			v.errf(b.Path.Line, bp, "binary path %q is not absolute", b.Path.V)
		case len(b.Path.V) > maxPathBytes:
			v.errf(b.Path.Line, bp, "path is longer than %d bytes", maxPathBytes)
		case !validBinaryGlob(b.Path.V):
			v.errf(b.Path.Line, bp, "invalid glob %q", b.Path.V)
		default:
			rule.Binaries = append(rule.Binaries, b.Path.V)
		}
	}
	if len(r.Binaries) == 0 {
		v.warnf("%s: binaries is empty, so this rule allows nothing", path)
	}
	for i, re := range r.Endpoints {
		ep, keep := v.endpoint(fmt.Sprintf("%s.endpoints[%d]", path, i), re)
		if !keep {
			continue
		}
		ep.Index = i
		dropFor := ""
		for _, m := range mws {
			if m.appliesTo(ep) {
				dropFor = m.key
				break
			}
		}
		if dropFor != "" {
			v.drop(key, i, ep.Dest(), []string{"network_middlewares." + dropFor})
			continue
		}
		rule.Endpoints = append(rule.Endpoints, ep)
	}
	if len(r.Endpoints) == 0 {
		v.warnf("%s: endpoints is empty, so this rule allows nothing", path)
	}
	return rule, ok
}

func (v *validator) drop(rule string, index int, dest string, fields []string) {
	v.dropped = append(v.dropped, DroppedEndpoint{Rule: rule, Index: index, Dest: dest, Fields: fields})
	v.warnf("network_policies.%s.endpoints[%d] (%s) dropped by --l4-only: uses %s", rule, index, dest, strings.Join(fields, ", "))
}

// endpoint validates one endpoint. keep is false when the endpoint is invalid
// or was dropped by --l4-only.
func (v *validator) endpoint(path string, e rawEndpoint) (Endpoint, bool) {
	before := len(v.problems)
	ep := Endpoint{}

	// Destination.
	if e.Host.Set {
		kind, host, ip, err := parseHost(e.Host.V)
		if err != nil {
			v.errf(e.Host.Line, path+".host", "%v", err)
		}
		ep.Kind, ep.Host, ep.IP = kind, host, ip
		if kind == HostIP && NeverAllowed(ip) {
			v.warnf("%s: %s is loopback, link-local or unspecified; no connection to it is ever allowed", path, ip)
		}
	} else {
		ep.Kind = HostNone
	}
	switch {
	case e.Port.Set && len(e.Ports) > 0:
		v.errf(e.Port.Line, path, "set port or ports, not both")
	case e.Port.Set:
		if e.Port.V < 1 || e.Port.V > 65535 {
			v.errf(e.Port.Line, path+".port", "port %d out of range", e.Port.V)
		}
		ep.Ports = []int{int(e.Port.V)}
	case len(e.Ports) > 0:
		seen := map[int]bool{}
		for i, p := range e.Ports {
			if p.V < 1 || p.V > 65535 {
				v.errf(p.Line, fmt.Sprintf("%s.ports[%d]", path, i), "port %d out of range", p.V)
				continue
			}
			if !seen[int(p.V)] {
				seen[int(p.V)] = true
				ep.Ports = append(ep.Ports, int(p.V))
			}
		}
		sort.Ints(ep.Ports)
	default:
		v.errf(0, path, "port or ports is required")
	}
	for i, s := range e.AllowedIPs {
		pfx, err := parsePrefix(s.V)
		if err != nil {
			v.errf(s.Line, fmt.Sprintf("%s.allowed_ips[%d]", path, i), "%v", err)
			continue
		}
		if overlapsNeverAllowed(pfx) {
			ep.BlocksAll = true
			v.warnf("%s.allowed_ips[%d]: %s overlaps loopback, link-local or unspecified addresses; like OpenShell, this endpoint blocks every connection", path, i, pfx)
		}
		ep.AllowedIPs = append(ep.AllowedIPs, pfx)
	}
	if ep.Kind == HostNone && len(e.AllowedIPs) == 0 {
		v.errf(0, path, "an endpoint without host must set allowed_ips")
	}

	// Inspection, credentials and protocol options.
	if e.Protocol.Set {
		switch {
		case e.Protocol.V == "tcp":
			ep.Protocol = "tcp"
		case requestProtocols[e.Protocol.V]:
		default:
			v.errf(e.Protocol.Line, path+".protocol", "must be rest, websocket, graphql, mcp, json-rpc or tcp, got %q", e.Protocol.V)
		}
	}
	if e.TLS.Set {
		if e.TLS.V != "skip" {
			v.errf(e.TLS.Line, path+".tls", "the only accepted value is skip, got %q", e.TLS.V)
		} else {
			ep.TLSSkip = true
			if requestProtocols[e.Protocol.V] {
				v.errf(e.TLS.Line, path+".tls", "tls: skip cannot be used with protocol: %s", e.Protocol.V)
			}
		}
	}
	unsupported := v.inspectionFields(path, e)

	if len(v.problems) > before {
		return ep, false
	}
	if len(unsupported) > 0 {
		if v.opts.L4Only {
			v.drop(lastRuleKey(path), endpointIndex(path), ep.Dest(), unsupported)
			return ep, false
		}
		v.errf(0, path, "%s not supported: %s (use --l4-only to drop this endpoint)", strings.Join(unsupported, ", "), UnsupportedMessage)
		return ep, false
	}
	if ep.Protocol == "" && !ep.TLSSkip {
		v.warnf("%s (%s): OpenShell would terminate TLS here and reject HTTP requests addressed to another host; localshell relays the connection without that check. Add `tls: skip` so the rule means the same under both", path, ep.Dest())
	}
	return ep, true
}

// inspectionFields checks the request-inspection, credential and protocol
// option fields. It reports constraint violations as errors and returns the
// fields localshell does not implement.
func (v *validator) inspectionFields(path string, e rawEndpoint) []string {
	var unsupported []string
	add := func(set bool, name string) {
		if set {
			unsupported = append(unsupported, name)
		}
	}
	proto := e.Protocol.V
	if requestProtocols[proto] {
		unsupported = append(unsupported, "protocol: "+proto)
	}
	add(e.Path.Set, "path")
	add(e.Enforcement.Set, "enforcement")
	add(e.Access.Set, "access")
	add(present(e.Rules), "rules")
	add(present(e.DenyRules), "deny_rules")
	// Feature switches whose false value is the default change nothing.
	add(e.AllowEncodedSlash.V, "allow_encoded_slash")
	add(e.ForwardRequestID.V, "forward_request_id")
	add(e.ForwardTraceContext.V, "forward_trace_context")
	add(present(e.CredentialBinding), "credential_binding")
	add(e.RequestBodyCredentialRewrite.V, "request_body_credential_rewrite")
	add(e.WebsocketCredentialRewrite.V, "websocket_credential_rewrite")
	add(e.AllowUninspectedCredentials.V, "allow_uninspected_credentials")
	add(e.CredentialSigning.Set, "credential_signing")
	add(e.SigningService.Set, "signing_service")
	add(e.SigningRegion.Set, "signing_region")
	add(e.PersistedQueries.Set, "persisted_queries")
	add(present(e.GraphqlPersistedQueries), "graphql_persisted_queries")
	add(e.GraphqlMaxBodyBytes.Set, "graphql_max_body_bytes")
	add(present(e.MCP), "mcp")
	add(present(e.JSONRPC), "json_rpc")

	// Constraints from the schema reference. localshell refuses or drops
	// these endpoints anyway, but a policy OpenShell would reject should
	// not pass `localshell check`.
	if e.Enforcement.Set && e.Enforcement.V != "enforce" && e.Enforcement.V != "audit" {
		v.errf(e.Enforcement.Line, path+".enforcement", "must be enforce or audit, got %q", e.Enforcement.V)
	}
	if e.Access.Set && e.Access.V != "read-only" && e.Access.V != "read-write" && e.Access.V != "full" {
		v.errf(e.Access.Line, path+".access", "must be read-only, read-write or full, got %q", e.Access.V)
	}
	if e.Access.Set && present(e.Rules) {
		v.errf(e.Access.Line, path, "access and rules cannot be combined")
	}
	switch proto {
	case "tcp":
		if !e.Host.Set {
			v.errf(e.Protocol.Line, path, "protocol: tcp requires a host")
		}
		if len(unsupported) > 0 {
			v.errf(e.Protocol.Line, path, "protocol: tcp accepts no request fields (found %s)", strings.Join(unsupported, ", "))
		}
	case "rest", "websocket", "graphql":
		if !e.Access.Set && !present(e.Rules) {
			v.errf(e.Protocol.Line, path, "protocol: %s needs access or rules", proto)
		}
	case "mcp":
		if !present(e.Rules) && !mcpAllowAll(e.MCP) {
			v.errf(e.Protocol.Line, path, "protocol: mcp needs rules unless mcp.allow_all_known_mcp_methods is true")
		}
		if e.Access.Set {
			v.errf(e.Access.Line, path, "access presets do not apply to mcp endpoints")
		}
	case "json-rpc":
		if !present(e.Rules) {
			v.errf(e.Protocol.Line, path, "protocol: json-rpc needs rules")
		}
		if e.Access.Set {
			v.errf(e.Access.Line, path, "access presets do not apply to json-rpc endpoints")
		}
	}
	if present(e.DenyRules) {
		if proto == "" {
			v.errf(e.DenyRules.Line, path+".deny_rules", "deny_rules require protocol")
		} else if proto != "mcp" && !e.Access.Set && !present(e.Rules) {
			v.errf(e.DenyRules.Line, path+".deny_rules", "deny_rules require rules or access")
		}
	}
	if e.CredentialSigning.Set {
		switch e.CredentialSigning.V {
		case "sigv4", "sigv4:body", "sigv4:no_body":
		default:
			v.errf(e.CredentialSigning.Line, path+".credential_signing", "must be sigv4, sigv4:body or sigv4:no_body, got %q", e.CredentialSigning.V)
		}
		if !e.SigningService.Set {
			v.errf(e.CredentialSigning.Line, path, "credential_signing requires signing_service")
		}
		if e.RequestBodyCredentialRewrite.V {
			v.errf(e.CredentialSigning.Line, path, "request_body_credential_rewrite cannot be combined with credential_signing")
		}
	}
	if e.WebsocketCredentialRewrite.V && proto != "websocket" {
		v.errf(e.WebsocketCredentialRewrite.Line, path+".websocket_credential_rewrite", "requires protocol: websocket")
	}
	if e.PersistedQueries.Set && e.PersistedQueries.V != "deny" && e.PersistedQueries.V != "allow_registered" {
		v.errf(e.PersistedQueries.Line, path+".persisted_queries", "must be deny or allow_registered, got %q", e.PersistedQueries.V)
	}
	return unsupported
}

func mcpAllowAll(n yaml.Node) bool {
	m := resolveAlias(&n)
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == "allow_all_known_mcp_methods" {
			val := resolveAlias(m.Content[i+1])
			return val.Tag == "!!bool" && strings.EqualFold(val.Value, "true")
		}
	}
	return false
}

// lastRuleKey and endpointIndex recover the rule key and index from an
// endpoint path "network_policies.<key>.endpoints[<i>]".
func lastRuleKey(path string) string {
	s := strings.TrimPrefix(path, "network_policies.")
	if i := strings.LastIndex(s, ".endpoints["); i >= 0 {
		return s[:i]
	}
	return s
}

func endpointIndex(path string) int {
	i := strings.LastIndex(path, "[")
	n, _ := strconv.Atoi(strings.TrimSuffix(path[i+1:], "]"))
	return n
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid IP address or CIDR %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// parseHost classifies and validates an endpoint host.
func parseHost(h string) (HostKind, string, netip.Addr, error) {
	if h == "" {
		return HostExact, "", netip.Addr{}, fmt.Errorf("host is empty")
	}
	if strings.HasPrefix(h, "[") {
		return HostExact, "", netip.Addr{}, fmt.Errorf("IPv6 host %q must not use brackets", h)
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" {
			return HostIP, "", netip.Addr{}, fmt.Errorf("host %q must not have a zone", h)
		}
		ip = NormalizeAddr(ip)
		return HostIP, ip.String(), ip, nil
	}
	kind, host, err := parseHostPattern(h)
	return kind, host, netip.Addr{}, err
}

// parseHostPattern validates a hostname or wildcard pattern:
// at least three labels for wildcards, `*` within the first label or as a
// whole later label, `**` only as the whole first label.
func parseHostPattern(h string) (HostKind, string, error) {
	host := strings.ToLower(h)
	if len(host) > 253 {
		return HostExact, "", fmt.Errorf("host %q is longer than 253 characters", h)
	}
	labels := strings.Split(host, ".")
	wild := strings.Contains(host, "*")
	for i, l := range labels {
		if l == "" {
			return HostExact, "", fmt.Errorf("host %q has an empty label", h)
		}
		if len(l) > 63 {
			return HostExact, "", fmt.Errorf("host %q has a label longer than 63 characters", h)
		}
		if strings.Contains(l, "**") && (i != 0 || l != "**") {
			return HostExact, "", fmt.Errorf("host %q: ** is allowed only as the whole first label", h)
		}
		if i > 0 && strings.Contains(l, "*") && l != "*" {
			return HostExact, "", fmt.Errorf("host %q: * after the first label must be a whole label", h)
		}
		for _, c := range strings.ReplaceAll(l, "*", "") {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return HostExact, "", fmt.Errorf("host %q contains %q", h, c)
			}
		}
	}
	if wild {
		if len(labels) < 3 {
			return HostWildcard, "", fmt.Errorf("wildcard host %q needs at least three labels", h)
		}
		return HostWildcard, host, nil
	}
	return HostExact, host, nil
}

// overlapConsistency enforces that endpoints naming the same host and port
// agree on tls, allowed_ips and protocol. OpenShell also checks endpoints
// whose wildcards can match the same name; localshell checks only identical
// host strings, the common case.
func (v *validator) overlapConsistency(rules map[string]rawRule, keys []string) {
	type settings struct {
		tls, ips, proto, where string
		path                   bool
	}
	seen := map[string]settings{}
	for _, key := range keys {
		for i, e := range rules[key].Endpoints {
			if !e.Host.Set {
				continue
			}
			var ips []string
			for _, s := range e.AllowedIPs {
				if p, err := parsePrefix(s.V); err == nil {
					ips = append(ips, p.String())
				}
			}
			sort.Strings(ips)
			cur := settings{tls: e.TLS.V, ips: strings.Join(ips, ","), proto: e.Protocol.V,
				where: fmt.Sprintf("network_policies.%s.endpoints[%d]", key, i), path: e.Path.Set}
			ports := []int64{e.Port.V}
			if len(e.Ports) > 0 {
				ports = ports[:0]
				for _, p := range e.Ports {
					ports = append(ports, p.V)
				}
			}
			for _, port := range ports {
				id := strings.ToLower(e.Host.V) + ":" + strconv.FormatInt(port, 10)
				prev, ok := seen[id]
				if !ok {
					seen[id] = cur
					continue
				}
				if prev.tls != cur.tls || prev.ips != cur.ips || (prev.proto != cur.proto && !prev.path && !cur.path) {
					v.errf(e.Host.Line, cur.where, "endpoints for %s must use the same tls, allowed_ips and protocol as %s", id, prev.where)
				}
			}
		}
	}
}
