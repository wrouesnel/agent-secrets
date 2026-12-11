//go:build windows

package recipe

import "os"

// Windows can't cheaply tell whether a process exists; never sweep there.
func processAlive(int) bool { return true }

func ownedByMe(os.FileInfo) bool { return false }
