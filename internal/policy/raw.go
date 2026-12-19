package policy

import (
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// The raw* types mirror the OpenShell policy schema (version 1) field for
// field, including the fields localshell does not implement. Knowing every
// field lets the loader tell "unknown field" (a typo, rejected like OpenShell
// does) apart from "known but unsupported here" (rejected with an explanation,
// or dropped with --l4-only).

type rawPolicy struct {
	Version            yInt                     `yaml:"version"`
	FilesystemPolicy   *rawFilesystem           `yaml:"filesystem_policy"`
	Landlock           *rawLandlock             `yaml:"landlock"`
	Process            *rawProcess              `yaml:"process"`
	NetworkPolicies    map[string]rawRule       `yaml:"network_policies"`
	NetworkMiddlewares map[string]rawMiddleware `yaml:"network_middlewares"`
}

type rawFilesystem struct {
	IncludeWorkdir yBool  `yaml:"include_workdir"`
	ReadOnly       []yStr `yaml:"read_only"`
	ReadWrite      []yStr `yaml:"read_write"`
}

type rawLandlock struct {
	Compatibility yStr `yaml:"compatibility"`
}

type rawProcess struct {
	RunAsUser  yStr `yaml:"run_as_user"`
	RunAsGroup yStr `yaml:"run_as_group"`
}

type rawRule struct {
	Name      yStr          `yaml:"name"`
	Endpoints []rawEndpoint `yaml:"endpoints"`
	Binaries  []rawBinary   `yaml:"binaries"`
}

type rawBinary struct {
	Path yStr `yaml:"path"`
}

type rawEndpoint struct {
	// Destination fields.
	Host       yStr   `yaml:"host"`
	Port       yInt   `yaml:"port"`
	Ports      []yInt `yaml:"ports"`
	Path       yStr   `yaml:"path"`
	AllowedIPs []yStr `yaml:"allowed_ips"`

	// Inspection fields.
	Protocol            yStr      `yaml:"protocol"`
	TLS                 yStr      `yaml:"tls"`
	Enforcement         yStr      `yaml:"enforcement"`
	Access              yStr      `yaml:"access"`
	Rules               yaml.Node `yaml:"rules"`
	DenyRules           yaml.Node `yaml:"deny_rules"`
	AllowEncodedSlash   yBool     `yaml:"allow_encoded_slash"`
	ForwardRequestID    yBool     `yaml:"forward_request_id"`
	ForwardTraceContext yBool     `yaml:"forward_trace_context"`

	// Credential fields.
	CredentialBinding            yaml.Node `yaml:"credential_binding"`
	RequestBodyCredentialRewrite yBool     `yaml:"request_body_credential_rewrite"`
	WebsocketCredentialRewrite   yBool     `yaml:"websocket_credential_rewrite"`
	AllowUninspectedCredentials  yBool     `yaml:"allow_uninspected_credentials"`
	CredentialSigning            yStr      `yaml:"credential_signing"`
	SigningService               yStr      `yaml:"signing_service"`
	SigningRegion                yStr      `yaml:"signing_region"`

	// Protocol options.
	PersistedQueries        yStr      `yaml:"persisted_queries"`
	GraphqlPersistedQueries yaml.Node `yaml:"graphql_persisted_queries"`
	GraphqlMaxBodyBytes     yInt      `yaml:"graphql_max_body_bytes"`
	MCP                     yaml.Node `yaml:"mcp"`
	JSONRPC                 yaml.Node `yaml:"json_rpc"`
}

type rawMiddleware struct {
	Middleware yStr                `yaml:"middleware"`
	Endpoints  *rawMiddlewareHosts `yaml:"endpoints"`
	Order      yInt                `yaml:"order"`
	Config     yaml.Node           `yaml:"config"`
	OnError    yStr                `yaml:"on_error"`
	Name       yStr                `yaml:"name"`
}

type rawMiddlewareHosts struct {
	Include []yStr `yaml:"include"`
	Exclude []yStr `yaml:"exclude"`
}

// scalar marks the strict scalar types below. The schema walker treats them
// as leaves and leaves type checking to their UnmarshalYAML.
type scalar interface{ isScalar() }

// yStr accepts only YAML strings. `run_as_user: 1500` is an integer and is
// rejected, as serde rejects it in OpenShell.
type yStr struct {
	V    string
	Set  bool
	Line int
}

// yBool accepts only true and false.
type yBool struct {
	V    bool
	Set  bool
	Line int
}

// yInt accepts only plain decimal integers.
type yInt struct {
	V    int64
	Set  bool
	Line int
}

func (yStr) isScalar()  {}
func (yBool) isScalar() {}
func (yInt) isScalar()  {}

func (s *yStr) UnmarshalYAML(n *yaml.Node) error {
	n = resolveAlias(n)
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return typeError(n, "a string")
	}
	s.V, s.Set, s.Line = n.Value, true, n.Line
	return nil
}

func (b *yBool) UnmarshalYAML(n *yaml.Node) error {
	n = resolveAlias(n)
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
		return typeError(n, "a boolean")
	}
	switch strings.ToLower(n.Value) {
	case "true":
		b.V = true
	case "false":
		b.V = false
	default:
		return typeError(n, "true or false")
	}
	b.Set, b.Line = true, n.Line
	return nil
}

func (i *yInt) UnmarshalYAML(n *yaml.Node) error {
	n = resolveAlias(n)
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
		return typeError(n, "an integer")
	}
	v, err := strconv.ParseInt(strings.TrimPrefix(n.Value, "+"), 10, 64)
	if err != nil {
		return typeError(n, "a decimal integer")
	}
	i.V, i.Set, i.Line = v, true, n.Line
	return nil
}

func typeError(n *yaml.Node, want string) error {
	got := "a " + strings.TrimPrefix(n.Tag, "!!")
	switch n.Kind {
	case yaml.MappingNode:
		got = "a mapping"
	case yaml.SequenceNode:
		got = "a list"
	}
	return fmt.Errorf("line %d: expected %s, got %s", n.Line, want, got)
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

func present(n yaml.Node) bool { return n.Kind != 0 }
