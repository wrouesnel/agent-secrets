package agent_secrets_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/entrypoints/agent_secrets"
	"github.com/wrouesnel/agent-secrets/version"
	"github.com/wrouesnel/ctxstdio"
)

// runEntrypoint invokes the entrypoint as though from the command line and captures its output.
func runEntrypoint(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	stdOut, stdErr := new(bytes.Buffer), new(bytes.Buffer)
	ctx := ctxstdio.Set(context.Background(), stdOut, stdErr, os.Stdin)
	exitCode := agent_secrets.Entrypoint(ctx, args)
	return exitCode, stdOut.String(), stdErr.String()
}

// writeConfig writes a config file to a temporary directory and returns its path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(configPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return configPath
}

func TestVersion(t *testing.T) {
	exitCode, stdOut, _ := runEntrypoint(t, "--version")
	if exitCode != 0 {
		t.Fatalf("exit code: got %d, want 0", exitCode)
	}
	if !strings.Contains(stdOut, version.Version) {
		t.Errorf("stdout %q does not contain version %q", stdOut, version.Version)
	}
}

func TestCheckConfig(t *testing.T) {
	configPath := writeConfig(t, "version: 1\nstate_dir: "+t.TempDir()+"\nbackends:\n  kr: {kind: memory}\n")
	exitCode, stdOut, stdErr := runEntrypoint(t, "--config-file", configPath, "check-config")
	if exitCode != 0 {
		t.Fatalf("exit code: got %d, want 0: %s", exitCode, stdErr)
	}
	if !strings.Contains(stdOut, "Entries: 0") {
		t.Errorf("unexpected output %q", stdOut)
	}
}

func TestExecPassesExitCode(t *testing.T) {
	configPath := writeConfig(t, `version: 1
state_dir: `+t.TempDir()+`
backends:
  kr: {kind: memory}
catalog:
  entries:
    - {id: lit, type: api-token, service: x.example, fields: {token: {value: "abcdef"}}}
`)
	exitCode, _, stdErr := runEntrypoint(t, "--config-file", configPath, "exec", "api-token@x.example", "--", "sh", "-c", `test "$API_TOKEN" = abcdef && exit 3`)
	if exitCode != 3 {
		t.Fatalf("exit code: got %d, want 3: %s", exitCode, stdErr)
	}
}

func TestMissingConfigFileFails(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "missing.yml")
	if exitCode, _, _ := runEntrypoint(t, "--config-file", configPath, "check-config"); exitCode != 1 {
		t.Fatalf("exit code: got %d, want 1", exitCode)
	}
}

func TestInvalidFlagFails(t *testing.T) {
	exitCode, _, stdErr := runEntrypoint(t, "--no-such-flag")
	if exitCode == 0 {
		t.Fatal("exit code: got 0, want non-zero")
	}
	if !strings.Contains(stdErr, "no-such-flag") {
		t.Errorf("stderr %q does not mention the bad flag", stdErr)
	}
}
