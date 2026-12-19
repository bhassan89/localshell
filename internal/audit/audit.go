// Package audit writes one JSON line per connection decision and per policy
// reload.
//
// Field names follow OCSF Network Activity (class 4001) loosely:
//
//	ts                -> time
//	event             -> activity_name ("connection" or "policy_reload")
//	decision          -> disposition (Allowed / Blocked)
//	rule              -> firewall_rule.name
//	binary            -> actor.process.file.path
//	pid               -> actor.process.pid
//	ancestors         -> actor.process.parent_process chain
//	host, ip, port    -> dst_endpoint.hostname / ip / port
//	reason, code      -> status_detail / status_code
//	policy_generation -> policy.version
//
// No request content, headers or credentials are recorded: localshell never
// sees them.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

type Record struct {
	TS               time.Time `json:"ts"`
	Event            string    `json:"event"`
	Decision         string    `json:"decision,omitempty"`
	Rule             string    `json:"rule,omitempty"`
	Binary           string    `json:"binary,omitempty"`
	PID              int       `json:"pid,omitempty"`
	Ancestors        []string  `json:"ancestors,omitempty"`
	Host             string    `json:"host,omitempty"`
	IP               string    `json:"ip,omitempty"`
	Port             int       `json:"port,omitempty"`
	Proxy            string    `json:"proxy,omitempty"` // connect, http, socks5
	Code             string    `json:"code,omitempty"`
	Reason           string    `json:"reason,omitempty"`
	PolicyGeneration int       `json:"policy_generation"`
}

// Logger writes records as JSON lines. A nil *Logger discards.
type Logger struct {
	mu  sync.Mutex
	w   io.Writer
	now func() time.Time
}

func New(w io.Writer) *Logger { return &Logger{w: w, now: time.Now} }

func (l *Logger) Log(r Record) {
	if l == nil || l.w == nil {
		return
	}
	if r.TS.IsZero() {
		r.TS = l.now().UTC()
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.w.Write(append(b, '\n'))
}
