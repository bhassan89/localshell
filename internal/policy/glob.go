package policy

import (
	"path"
	"strings"
)

// Glob matching follows OpenShell's "Matcher Semantics":
//
//   - `*` matches any characters except the separator.
//   - `**` as a whole segment matches one or more segments. Next to other
//     characters it behaves like `*`.
//   - `?` and bracket classes match one character (binary paths only;
//     endpoint hosts accept only `*` and `**`).
//
// Binary paths split at `/` and are case-sensitive. Hosts split at `.` and are
// case-insensitive.

// MatchBinary reports whether an executable path matches a binary glob.
func MatchBinary(pattern, exe string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(exe, "/"), binarySegment)
}

// MatchHost reports whether a hostname matches an endpoint host pattern.
func MatchHost(pattern, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return matchSegments(strings.Split(strings.ToLower(pattern), "."), strings.Split(host, "."), hostSegment)
}

func matchSegments(pat, s []string, seg func(p, s string) bool) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			// Needs at least one segment.
			for i := 1; i <= len(s); i++ {
				if matchSegments(pat[1:], s[i:], seg) {
					return true
				}
			}
			return false
		}
		if len(s) == 0 || !seg(pat[0], s[0]) {
			return false
		}
		pat, s = pat[1:], s[1:]
	}
	return len(s) == 0
}

func binarySegment(p, s string) bool {
	ok, err := path.Match(collapseStars(p), s)
	return err == nil && ok
}

func hostSegment(p, s string) bool {
	return wildcard(collapseStars(p), s)
}

func collapseStars(p string) string {
	for strings.Contains(p, "**") {
		p = strings.ReplaceAll(p, "**", "*")
	}
	return p
}

// wildcard matches s against p where only `*` is special.
func wildcard(p, s string) bool {
	for {
		i := strings.IndexByte(p, '*')
		if i < 0 {
			return p == s
		}
		if !strings.HasPrefix(s, p[:i]) {
			return false
		}
		s, p = s[i:], p[i+1:]
		if p == "" {
			return true
		}
		for j := 0; j <= len(s); j++ {
			if wildcard(p, s[j:]) {
				return true
			}
		}
		return false
	}
}

// validBinaryGlob reports whether path.Match accepts every segment.
func validBinaryGlob(p string) bool {
	for _, s := range strings.Split(p, "/") {
		if _, err := path.Match(collapseStars(s), ""); err != nil {
			return false
		}
	}
	return true
}
