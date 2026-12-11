//go:build windows

package proc

import "os/exec"

func setGroup(*exec.Cmd, bool) {}

func terminate(cmd *exec.Cmd, _ bool) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}

func signalOf(*exec.ExitError) (int, bool) { return 0, false }

// Reap is a no-op on Windows.
func Reap(*exec.Cmd, bool) {}
