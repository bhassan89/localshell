package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestJSONLines(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	l.Log(Record{Event: "connection", Decision: "deny", Binary: "/usr/bin/curl", Host: "example.com", Port: 443, Reason: "no rule allows example.com:443", PolicyGeneration: 1})
	l.Log(Record{Event: "policy_reload", Decision: "rejected", PolicyGeneration: 1})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 lines, got %q", buf.String())
	}
	want := `{"ts":"2026-01-02T03:04:05Z","event":"connection","decision":"deny","binary":"/usr/bin/curl","host":"example.com","port":443,"reason":"no rule allows example.com:443","policy_generation":1}`
	if lines[0] != want {
		t.Fatalf("got  %s\nwant %s", lines[0], want)
	}
	var r Record
	if err := json.Unmarshal([]byte(lines[1]), &r); err != nil || r.Event != "policy_reload" {
		t.Fatalf("%v %+v", err, r)
	}
	var nilLogger *Logger
	nilLogger.Log(Record{}) // must not panic
}
