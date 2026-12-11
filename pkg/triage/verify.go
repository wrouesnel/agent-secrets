package triage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/audit"
	"github.com/wrouesnel/agent-secrets/pkg/proc"
)

// Verification records one check of a pending value.
type Verification struct {
	Time     time.Time `json:"time"`
	By       string    `json:"by"`
	Command  string    `json:"command"`
	Vars     []string  `json:"vars"`
	ExitCode int       `json:"exit_code"`
}

// Verify runs a check command with pending values in environment variables
// (env maps VAR to a field; an empty field means the only secret field) and
// returns only its exit code. The command's output is discarded so the value
// can't be echoed back to the reviewer.
func (m *Manager) Verify(ctx context.Context, id, by string, env map[string]string, argv []string, timeout time.Duration) (int, error) {
	r, err := m.Get(id)
	if err != nil {
		return 0, err
	}
	if r.Kind != KindStore || r.Status != StatusPending {
		return 0, fmt.Errorf("%s is not a pending store request", id)
	}
	if len(argv) == 0 {
		return 0, errors.New("no command given")
	}
	if len(env) == 0 {
		return 0, errors.New("name at least one variable to put the value in (--env VAR or --env VAR=field)")
	}
	b, err := m.backend(r.Backend)
	if err != nil {
		return 0, err
	}
	var vars, environ []string
	for name, field := range env {
		if field == "" {
			if len(r.SecretKeys) != 1 {
				return 0, fmt.Errorf("say which field %s gets (fields: %s)", name, strings.Join(r.SecretKeys, ", "))
			}
			field = r.SecretKeys[0]
		}
		var val string
		if v, ok := r.Plain[field]; ok {
			val = v
		} else {
			found := false
			for _, k := range r.SecretKeys {
				found = found || k == field
			}
			if !found {
				return 0, fmt.Errorf("no field %q in %s", field, id)
			}
			sv, err := b.Get(ctx, m.quarantineRef(r.ID, field))
			if err != nil {
				return 0, fmt.Errorf("reading quarantined %s: %w", field, err)
			}
			val = sv.Reveal()
			sv.Wipe()
		}
		environ = append(environ, name+"="+val)
		vars = append(vars, name)
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	proc.Prepare(cmd, true)
	cmd.Env = append(os.Environ(), environ...)
	// No stdin, and output goes to the null device, so the value can't be
	// echoed back and no pipe can hold the call open.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, nil, nil
	runErr := cmd.Run()
	proc.Reap(cmd, true)
	code, ok := proc.ExitCode(runErr)
	if !ok {
		return 0, runErr
	}
	r.Verifications = append(r.Verifications, Verification{Time: m.now(), By: by, Command: filepath.Base(argv[0]), Vars: vars, ExitCode: code})
	m.Audit.Record(audit.Event{Session: by, Action: "store.verify", ID: r.ID, Command: argv[0], Outcome: fmt.Sprintf("exit %d", code)})
	return code, m.save(r)
}
