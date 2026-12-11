// Package audit appends one JSON line per action to the audit log. It never
// records values or command output.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one audited action.
type Event struct {
	Time    time.Time `json:"time"`
	Session string    `json:"session,omitempty"`
	Action  string    `json:"action"`
	Query   string    `json:"query,omitempty"`
	Entry   string    `json:"entry,omitempty"`
	Type    string    `json:"type,omitempty"`
	Issued  string    `json:"issued_type,omitempty"`
	Backend string    `json:"backend,omitempty"`
	Recipe  string    `json:"recipe,omitempty"`
	Command string    `json:"command,omitempty"`
	ID      string    `json:"id,omitempty"`
	Outcome string    `json:"outcome"`
	Detail  string    `json:"detail,omitempty"`
}

// Log is an append-only JSONL file.
type Log struct {
	mu   sync.Mutex
	path string
}

// New returns a log at dir/audit.jsonl.
func New(dir string) *Log { return &Log{path: filepath.Join(dir, "audit.jsonl")} }

// Record appends an event; failures to write are ignored, so auditing never
// blocks use.
func (l *Log) Record(ev Event) {
	if l == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_ = os.MkdirAll(filepath.Dir(l.path), 0o700)
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}
