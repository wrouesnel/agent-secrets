//go:build windows

package agent_secrets

import (
	"os"
	"syscall"
)

// handledSignals cancel the running command.
//
//nolint:gochecknoglobals
var handledSignals = []os.Signal{os.Interrupt, syscall.SIGTERM}
