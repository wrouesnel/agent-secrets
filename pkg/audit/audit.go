// Package audit appends one JSON line per action to the audit log. It never
// records values or command output.
package audit

import (
	"encoding/json"
	"os"
	"sync"
	"time"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"
	"go.uber.org/zap"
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
	mu     sync.Mutex
	path   *pathlib.Path
	warned bool
}

// New returns a log at dir/audit.jsonl on fs.
func New(fs afero.Fs, dir string) *Log {
	return &Log{path: pathlib.NewPath(dir, pathlib.PathWithAfero(fs)).Join("audit.jsonl")}
}

// Path is the log file's path.
func (l *Log) Path() string { return l.path.String() }

// Record appends an event. A failure to write is logged once and otherwise
// ignored, so auditing never blocks use.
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
	if err := l.append(append(data, '\n')); err != nil && !l.warned {
		l.warned = true
		zap.L().Warn("Could not write the audit log", zap.String("path", l.path.String()), zap.Error(err))
	}
}

func (l *Log) append(line []byte) error {
	if err := l.path.Parent().MkdirAllMode(0o700); err != nil {
		return err
	}
	f, err := l.path.OpenFileMode(os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}
