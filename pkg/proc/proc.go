// Package proc runs child processes for agent-secrets: it stops them
// cleanly on timeout or cancellation, reports exit codes the way a shell
// does, and bounds captured output.
package proc

import (
	"errors"
	"os/exec"
	"sync"
	"time"
)

// GracePeriod is how long a cancelled child has to exit after it is sent
// SIGTERM, and how long its leftover output pipes are waited on, before it
// is killed.
const GracePeriod = 5 * time.Second

// Prepare sets cmd up to be stopped when its context ends: with SIGTERM
// first, then SIGKILL after GracePeriod. With isolate, the child gets its
// own process group, so that the whole group is signalled and background
// children holding the output pipes can't keep the call waiting. Only
// isolate a child that doesn't use the terminal.
func Prepare(cmd *exec.Cmd, isolate bool) {
	setGroup(cmd, isolate)
	cmd.Cancel = func() error { return terminate(cmd, isolate) }
	cmd.WaitDelay = GracePeriod
}

// ExitCode turns the error from cmd.Run or cmd.Wait into an exit status. A
// child killed by a signal gets 128 plus the signal number, as in a shell.
// ok is false if the child couldn't be run at all.
func ExitCode(err error) (code int, ok bool) {
	if err == nil {
		return 0, true
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		if errors.Is(err, exec.ErrWaitDelay) {
			return 0, true
		}
		return 127, false
	}
	if sig, signalled := signalOf(exitErr); signalled {
		return 128 + sig, true
	}
	return exitErr.ExitCode(), true
}

// TailBuffer is an io.Writer that keeps only the last Limit bytes written.
type TailBuffer struct {
	Limit int

	mu        sync.Mutex
	buf       []byte
	truncated bool
}

func (t *TailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.Limit; t.Limit > 0 && over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
		t.truncated = true
	}
	return len(p), nil
}

// Bytes returns what was kept, and whether anything was dropped.
func (t *TailBuffer) Bytes() ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.buf...), t.truncated
}
