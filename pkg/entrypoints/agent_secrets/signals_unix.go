//go:build !windows

package agent_secrets

import (
	"os"
	"syscall"
)

// handledSignals cancel the running command. SIGHUP is included because
// closing a terminal or tmux pane sends it, and the process must still
// clean up its temporary files.
//
//nolint:gochecknoglobals
var handledSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
