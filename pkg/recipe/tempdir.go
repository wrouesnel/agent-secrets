package recipe

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"
	logutil "github.com/wrouesnel/go.logutil"
	"go.uber.org/zap"

	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// TempBase is where the file recipe makes its private directories:
// $XDG_RUNTIME_DIR (a per-user tmpfs on most Linux systems, so files never
// reach disk) when it is set, otherwise the system temporary directory.
func TempBase(fs afero.Fs) string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		if fi, err := fs.Stat(d); err == nil && fi.IsDir() {
			return d
		}
	}
	return os.TempDir()
}

const tempDirPrefix = "agent-secrets-"

// tempPrefix names a directory after this process, so SweepStale can tell
// when its owner has gone.
func tempPrefix() string {
	return fmt.Sprintf("%s%d-", tempDirPrefix, os.Getpid())
}

// SweepStale removes file-recipe directories left behind by agent-secrets
// processes that no longer exist, for example ones killed with SIGKILL
// before they could clean up. It returns how many it removed.
func SweepStale(ctx context.Context, fs afero.Fs) int {
	l := logutil.FromCtx(ctx)
	base := pathlib.NewPath(TempBase(fs), pathlib.PathWithAfero(fs))
	entries, err := base.ReadDir()
	if err != nil {
		l.Debug("Could not list the temporary directory", zap.String("dir", base.String()), zap.Error(err))
		return 0
	}
	removed := 0
	for _, path := range entries {
		name := path.Name()
		if !strings.HasPrefix(name, tempDirPrefix) {
			continue
		}
		pidStr, _, ok := strings.Cut(strings.TrimPrefix(name, tempDirPrefix), "-")
		pid, err := strconv.Atoi(pidStr)
		if !ok || err != nil || pid <= 0 || processAlive(pid) {
			continue
		}
		if fi, err := path.Lstat(); err != nil || !fi.IsDir() || !ownedByMe(fi) {
			continue
		}
		if err := path.RemoveAll(); err != nil {
			l.Warn("Could not remove a stale temporary directory", zap.String("dir", path.String()), zap.Error(err))
			continue
		}
		removed++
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
