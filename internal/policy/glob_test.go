package policy

import "testing"

func TestMatchBinary(t *testing.T) {
	tests := []struct {
		pattern, path string
		want          bool
	}{
		{"/usr/bin/curl", "/usr/bin/curl", true},
		{"/usr/bin/curl", "/usr/bin/curl2", false},
		{"/usr/bin/curl", "/usr/local/bin/curl", false},
		{"/usr/bin/curl", "/USR/BIN/CURL", false}, // case-sensitive
		{"/usr/lib/jvm/*/bin/java", "/usr/lib/jvm/java-21/bin/java", true},
		{"/usr/lib/jvm/*/bin/java", "/usr/lib/jvm/a/b/bin/java", false}, // * stops at /
		{"/opt/**/node", "/opt/a/node", true},
		{"/opt/**/node", "/opt/a/b/c/node", true},
		{"/opt/**/node", "/opt/node", false}, // ** needs one segment
		{"/opt/**", "/opt", false},
		{"/opt/**", "/opt/x", true},
		{"/opt/**secret**/bin", "/opt/mysecretdir/bin", true}, // ** inside a segment acts like *
		{"/opt/**secret**/bin", "/opt/a/secret/bin", false},
		{"/usr/bin/python3.1?", "/usr/bin/python3.12", true},
		{"/usr/bin/python3.1?", "/usr/bin/python3.1", false},
		{"/usr/bin/python3.1[0-2]", "/usr/bin/python3.12", true},
		{"/usr/bin/python3.1[0-2]", "/usr/bin/python3.13", false},
		{"/usr/bin/*", "/usr/bin/", true},
	}
	for _, tt := range tests {
		if got := MatchBinary(tt.pattern, tt.path); got != tt.want {
			t.Errorf("MatchBinary(%q, %q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestMatchHost(t *testing.T) {
	tests := []struct {
		pattern, host string
		want          bool
	}{
		{"api.example.com", "API.EXAMPLE.COM", true}, // case-insensitive
		{"api.example.com", "api.example.com.", true},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "example.com", false},
		{"**.example.com", "a.b.example.com", true},
		{"**.example.com", "api.example.com", true},
		{"**.example.com", "example.com", false},
		{"*-api.example.com", "eu-api.example.com", true},
		{"*-api.example.com", "eu.api.example.com", false},
		{"api.*.example.com", "api.eu.example.com", true},
		{"api.*.example.com", "api.eu.west.example.com", false},
		{"*.example.com", "api.example.com.evil.test", false},
		{"*.example.com", "evilexample.com", false},
	}
	for _, tt := range tests {
		if got := MatchHost(tt.pattern, tt.host); got != tt.want {
			t.Errorf("MatchHost(%q, %q) = %v, want %v", tt.pattern, tt.host, got, tt.want)
		}
	}
}
