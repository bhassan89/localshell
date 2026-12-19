package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// MaxPolicyBytes is OpenShell's limit on a policy file.
const MaxPolicyBytes = 4 << 20

// Options change how unsupported fields are handled.
type Options struct {
	// L4Only drops endpoints that use request inspection, credentials or
	// middleware instead of refusing the policy. Dropping makes the policy
	// narrower than under OpenShell, never broader.
	L4Only bool
}

// Error collects every problem found in a policy.
type Error struct {
	Problems []string
}

func (e *Error) Error() string {
	if len(e.Problems) == 1 {
		return "invalid policy: " + e.Problems[0]
	}
	return fmt.Sprintf("invalid policy (%d problems):\n  %s", len(e.Problems), strings.Join(e.Problems, "\n  "))
}

// LoadFile reads and validates a policy file.
func LoadFile(path string, opts Options) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	return Load(data, opts)
}

// Load parses and validates policy YAML.
func Load(data []byte, opts Options) (*Policy, error) {
	if len(data) > MaxPolicyBytes {
		return nil, &Error{Problems: []string{fmt.Sprintf("policy is larger than %d bytes", MaxPolicyBytes)}}
	}
	root, err := parseDocument(data)
	if err != nil {
		return nil, &Error{Problems: []string{err.Error()}}
	}
	var problems []string
	walkSchema(root, reflect.TypeOf(rawPolicy{}), "", &problems)
	if len(problems) > 0 {
		return nil, &Error{Problems: problems}
	}
	var raw rawPolicy
	if err := root.Decode(&raw); err != nil {
		return nil, &Error{Problems: decodeProblems(err)}
	}
	return validate(&raw, ruleOrder(root, "network_policies"), ruleOrder(root, "network_middlewares"), opts)
}

func parseDocument(data []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("policy is empty")
		}
		return nil, fmt.Errorf("yaml: %v", strings.TrimPrefix(err.Error(), "yaml: "))
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("policy must be a single YAML document")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("policy is empty")
	}
	root := resolveAlias(doc.Content[0])
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return nil, errors.New("policy is empty")
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: policy must be a mapping", root.Line)
	}
	return root, nil
}

var (
	nodeType   = reflect.TypeOf(yaml.Node{})
	scalarType = reflect.TypeOf((*scalar)(nil)).Elem()
)

// walkSchema checks the YAML tree against the raw types before decoding:
// unknown fields, duplicate keys and explicit nulls are reported with their
// path. yaml.v3 only enforces these when decoding straight from bytes, and
// its messages do not say where in the policy the problem is.
//
// OpenShell rejects null for declared objects. localshell rejects it for every
// declared field, which is stricter but never changes what a valid OpenShell
// policy means.
func walkSchema(n *yaml.Node, t reflect.Type, path string, problems *[]string) {
	n = resolveAlias(n)
	if t == nodeType {
		checkDuplicates(n, path, problems)
		return
	}
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		*problems = append(*problems, fmt.Sprintf("line %d: %s: null is not allowed", n.Line, displayPath(path)))
		return
	}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(scalarType) {
		return // type checked by UnmarshalYAML
	}
	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return // decode reports the type error
		}
		fields := yamlFields(t)
		seen := map[string]int{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if prev, ok := seen[k.Value]; ok {
				*problems = append(*problems, fmt.Sprintf("line %d: %s: duplicate key %q (first at line %d)", k.Line, displayPath(path), k.Value, prev))
				continue
			}
			seen[k.Value] = k.Line
			ft, ok := fields[k.Value]
			if !ok {
				*problems = append(*problems, fmt.Sprintf("line %d: %s: unknown field %q", k.Line, displayPath(path), k.Value))
				continue
			}
			walkSchema(v, ft, joinPath(path, k.Value), problems)
		}
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			return
		}
		for i, c := range n.Content {
			walkSchema(c, t.Elem(), fmt.Sprintf("%s[%d]", path, i), problems)
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return
		}
		seen := map[string]int{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if prev, ok := seen[k.Value]; ok {
				*problems = append(*problems, fmt.Sprintf("line %d: %s: duplicate key %q (first at line %d)", k.Line, displayPath(path), k.Value, prev))
				continue
			}
			seen[k.Value] = k.Line
			walkSchema(v, t.Elem(), joinPath(path, k.Value), problems)
		}
	}
}

// checkDuplicates rejects repeated keys inside opaque values (request rules,
// middleware config), matching OpenShell's parser, which refuses duplicate
// keys anywhere in the document.
func checkDuplicates(n *yaml.Node, path string, problems *[]string) {
	n = resolveAlias(n)
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.MappingNode:
		seen := map[string]int{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if prev, ok := seen[k.Value]; ok {
				*problems = append(*problems, fmt.Sprintf("line %d: %s: duplicate key %q (first at line %d)", k.Line, displayPath(path), k.Value, prev))
			}
			seen[k.Value] = k.Line
			checkDuplicates(n.Content[i+1], joinPath(path, k.Value), problems)
		}
	case yaml.SequenceNode:
		for i, c := range n.Content {
			checkDuplicates(c, fmt.Sprintf("%s[%d]", path, i), problems)
		}
	}
}

func yamlFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if name == "" || name == "-" {
			continue
		}
		out[name] = f.Type
	}
	return out
}

func joinPath(base, key string) string {
	if base == "" {
		return key
	}
	return base + "." + key
}

func displayPath(p string) string {
	if p == "" {
		return "(top level)"
	}
	return p
}

// decodeProblems turns yaml.v3 type errors into a list.
func decodeProblems(err error) []string {
	var te *yaml.TypeError
	if errors.As(err, &te) {
		out := make([]string, 0, len(te.Errors))
		for _, e := range te.Errors {
			out = append(out, cleanYAMLError(e))
		}
		sort.Strings(out)
		return out
	}
	return []string{cleanYAMLError(err.Error())}
}

func cleanYAMLError(s string) string {
	s = strings.TrimPrefix(s, "yaml: ")
	s = strings.ReplaceAll(s, "unmarshal errors:\n  ", "")
	for _, t := range []string{"[]policy.", "map[string]policy.", "policy."} {
		s = strings.ReplaceAll(s, t, "")
	}
	return s
}

// ruleOrder returns the keys of a top-level mapping in file order.
func ruleOrder(root *yaml.Node, section string) []string {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != section {
			continue
		}
		m := resolveAlias(root.Content[i+1])
		var keys []string
		for j := 0; j+1 < len(m.Content); j += 2 {
			keys = append(keys, m.Content[j].Value)
		}
		return keys
	}
	return nil
}
