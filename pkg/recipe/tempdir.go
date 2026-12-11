package recipe

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// TempBase is where the file recipe makes its private directories:
// $XDG_RUNTIME_DIR (a per-user tmpfs on most Linux systems, so files never
// reach disk) when it is set, otherwise the system temporary directory.
func TempBase() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return os.TempDir()
}

const tempDirPrefix = "agent-secrets-"

// tempPrefix names a directory after this process, so SweepStale can tell
// when its owner has gone.
func tempPrefix() string {
	return fmt.Sprintf("%s%d-*", tempDirPrefix, os.Getpid())
}

// SweepStale removes file-recipe directories left behind by agent-secrets
// processes that no longer exist, for example ones killed with SIGKILL
// before they could clean up. It returns how many it removed.
func SweepStale() int {
	base := TempBase()
	entries, err := os.ReadDir(base)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !strings.HasPrefix(name, tempDirPrefix) {
			continue
		}
		pidStr, _, ok := strings.Cut(strings.TrimPrefix(name, tempDirPrefix), "-")
		pid, err := strconv.Atoi(pidStr)
		if !ok || err != nil || pid <= 0 || processAlive(pid) {
			continue
		}
		path := filepath.Join(base, name)
		if fi, err := os.Lstat(path); err != nil || !ownedByMe(fi) {
			continue
		}
		if os.RemoveAll(path) == nil {
			removed++
		}
	}
	return removed
}

// fileName makes a field name safe to use as a file name.
func fileName(field string) string {
	name := strings.NewReplacer("/", "_", "\\", "_", "\x00", "_").Replace(field)
	if name == "" || strings.HasPrefix(name, ".") {
		name = "field" + name
	}
	return name
}

// checkEnvNames rejects variable names that aren't valid environment
// variable names.
func checkEnvNames(env map[string]string) error {
	for name := range env {
		if !types.ValidEnvName(name) {
			return fmt.Errorf("%q is not a valid environment variable name", name)
		}
	}
	return nil
}
