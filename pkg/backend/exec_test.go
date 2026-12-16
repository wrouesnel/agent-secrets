package backend

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// fileStore configures an exec backend over a directory of files, one per
// key, the way pass keeps one file per entry. Every command's arguments are
// logged to argv.log, so tests can check values never reach them.
func fileStore(t *testing.T) (config.ExecBackendConfig, string) {
	t.Helper()
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	log := filepath.Join(dir, "argv.log")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	sh := func(script string, args ...string) []string {
		return append([]string{"sh", "-c", `echo "$AGENT_SECRETS_OP $*" >> "$LOG"; ` + script, "sh", store}, args...)
	}
	t.Setenv("LOG", log)
	return config.ExecBackendConfig{
		Commands: config.ExecCommands{
			Get:    sh(`cat "$1/$2" 2>/dev/null || exit 2`, "{key}"),
			List:   sh(`cd "$1" && find . -type f | sed 's|^\./||' | sort`),
			Store:  sh(`mkdir -p "$(dirname "$1/$2")" && cat > "$1/$2"`, "{key}"),
			Delete: sh(`rm "$1/$2" 2>/dev/null || exit 2`, "{key}"),
		},
		Key:          "web/{service}/{user}",
		KeyPattern:   `^web/(?P<service>[^/]+)/(?P<user>[^/]+)$`,
		NotFoundExit: []int{2},
	}, dir
}

func TestExecRoundTrip(t *testing.T) {
	ctx := context.Background()
	cfg, dir := fileStore(t)
	e, err := NewExec("files", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c := e.Caps(); !c.Enumerate || !c.Store || !c.Delete || !c.Types {
		t.Errorf("caps %+v", c)
	}
	ref := Ref{"service": "example.com", "user": "alice"}
	if err := e.Store(ctx, ref, "example login", secret.FromString("hunter2-value\n"), false); err != nil {
		t.Fatal(err)
	}
	if err := e.Store(ctx, ref, "example login", secret.FromString("other"), false); !errors.Is(err, ErrExists) {
		t.Errorf("second store: %v, want ErrExists", err)
	}

	items, err := e.Enumerate(ctx)
	if err != nil || len(items) != 1 {
		t.Fatalf("%+v %v", items, err)
	}
	want := Ref{"key": "web/example.com/alice", "service": "example.com", "user": "alice"}
	if !sameAttrs(items[0].Attrs, want) {
		t.Errorf("listed %v, want %v", items[0].Attrs, want)
	}

	// The listed attributes and the original ones both find the value; one
	// trailing newline is removed.
	for _, r := range []Ref{items[0].Attrs, ref} {
		v, err := e.Get(ctx, r)
		if err != nil || v.Reveal() != "hunter2-value" {
			t.Errorf("get %v: %q %v", r, v.Reveal(), err)
		}
	}

	if err := e.Store(ctx, ref, "", secret.FromString("replaced"), true); err != nil {
		t.Fatal(err)
	}
	if v, _ := e.Get(ctx, ref); v.Reveal() != "replaced" {
		t.Errorf("after replace: %q", v.Reveal())
	}
	if err := e.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Get(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Errorf("get after delete: %v", err)
	}
	if err := e.Delete(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}

	log, err := os.ReadFile(filepath.Join(dir, "argv.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"hunter2", "replaced", "other"} {
		if strings.Contains(string(log), v) {
			t.Errorf("value %q reached a command line:\n%s", v, log)
		}
	}
	for _, op := range []string{"get ", "list ", "store ", "delete "} {
		if !strings.Contains(string(log), op) {
			t.Errorf("AGENT_SECRETS_OP %q never set:\n%s", op, log)
		}
	}
}

func TestExecRefusesLossyStore(t *testing.T) {
	cfg, _ := fileStore(t)
	e, _ := NewExec("files", cfg)
	err := e.Store(context.Background(), Ref{"service": "example.com", "user": "alice", "agent-secrets-type": "username-password"},
		"", secret.FromString("x"), false)
	if err == nil || !strings.Contains(err.Error(), "agent-secrets-type") {
		t.Errorf("lossy store: %v", err)
	}
	if err := e.Store(context.Background(), Ref{"service": "example.com"}, "", secret.FromString("x"), false); err == nil ||
		!strings.Contains(err.Error(), "needs attribute user") {
		t.Errorf("incomplete ref: %v", err)
	}
}

func TestExecRefusesHostileKeys(t *testing.T) {
	ctx := context.Background()
	cfg, _ := fileStore(t)
	e, _ := NewExec("files", cfg)
	for _, ref := range []Ref{
		{"service": "..", "user": "x"},
		{"key": "../../etc/passwd"},
		{"key": "a\nb"},
	} {
		if _, err := e.Get(ctx, ref); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("get %v: %v", ref, err)
		}
	}
	// A value turned into an option is refused before anything runs.
	cfg.Commands.Get = []string{"cat", "{key}"}
	e, _ = NewExec("files", cfg)
	if _, err := e.Get(ctx, Ref{"key": "--version"}); err == nil || !strings.Contains(err.Error(), "'-'") {
		t.Errorf("option injection: %v", err)
	}
	// Placeholders the item can't fill are an error; shell ${...} is left alone.
	cfg.Commands.Get = []string{"sh", "-c", `printf %s "${HOME:+ok}"`, "{vault}"}
	e, _ = NewExec("files", cfg)
	if _, err := e.Get(ctx, Ref{"key": "a"}); err == nil || !strings.Contains(err.Error(), "vault") {
		t.Errorf("missing placeholder: %v", err)
	}
	if v, err := e.Get(ctx, Ref{"key": "a", "vault": "v"}); err != nil || v.Reveal() != "ok" {
		t.Errorf("shell variable: %q %v", v.Reveal(), err)
	}
}

func TestExecJSONList(t *testing.T) {
	ctx := context.Background()
	e, err := NewExec("j", config.ExecBackendConfig{
		Commands: config.ExecCommands{
			Get: []string{"sh", "-c", `printf 'v-%s' "$1"`, "sh", "{id}"},
			List: []string{"printf", "%s\n",
				`{"label":"one","attributes":{"id":"1","service":"a.example"}}`,
				`{"label":"two","attributes":{"id":"2","service":"b.example"}}`},
		},
		ListFormat: "json",
	})
	if err != nil {
		t.Fatal(err)
	}
	items, err := e.Enumerate(ctx)
	if err != nil || len(items) != 2 {
		t.Fatalf("%+v %v", items, err)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Label < items[j].Label })
	if items[0].Attrs["service"] != "a.example" || items[1].Label != "two" {
		t.Errorf("%+v", items)
	}
	if v, err := e.Get(ctx, items[1].Attrs); err != nil || v.Reveal() != "v-2" {
		t.Errorf("get: %q %v", v.Reveal(), err)
	}
	if c := e.Caps(); c.Store || c.Delete || c.Types {
		t.Errorf("caps %+v", c)
	}
	if err := e.Store(ctx, Ref{"id": "3"}, "", secret.FromString("x"), false); !errors.Is(err, ErrUnsupported) {
		t.Errorf("store without a command: %v", err)
	}

	bad, _ := NewExec("j", config.ExecBackendConfig{Commands: config.ExecCommands{Get: []string{"true"}, List: []string{"echo", "not json"}}, ListFormat: "json"})
	if _, err := bad.Enumerate(ctx); err == nil {
		t.Error("malformed list line accepted")
	}
}

func TestExecFailures(t *testing.T) {
	ctx := context.Background()
	e, _ := NewExec("f", config.ExecBackendConfig{
		Commands: config.ExecCommands{Get: []string{"sh", "-c", `echo "no such entry: $AGENT_SECRETS_KEY" >&2; echo partial-secret; exit 1`}},
	})
	_, err := e.Get(ctx, Ref{"key": "x"})
	if err == nil || !strings.Contains(err.Error(), "no such entry: x") || !strings.Contains(err.Error(), "exit status 1") {
		t.Errorf("error %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "partial-secret") {
		t.Error("stdout included in the error")
	}

	slow, _ := NewExec("s", config.ExecBackendConfig{
		Commands: config.ExecCommands{Get: []string{"sh", "-c", "sleep 30 & sleep 30"}},
		Timeout:  config.Duration(300 * time.Millisecond),
	})
	start := time.Now()
	if _, err := slow.Get(ctx, Ref{}); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("timeout: %v", err)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("took %s", took)
	}

	big, _ := NewExec("b", config.ExecBackendConfig{Commands: config.ExecCommands{Get: []string{"sh", "-c", "head -c 2000000 /dev/zero"}}})
	if _, err := big.Get(ctx, Ref{}); err == nil || !strings.Contains(err.Error(), "more than") {
		t.Errorf("oversized value: %v", err)
	}
	if _, err := NewExec("n", config.ExecBackendConfig{}); err == nil {
		t.Error("backend without get accepted")
	}
}

// The documented pass wrapper stores, lists, reads and deletes, run against
// a fake pass that keeps values in plain files.
func TestPassWrapperExample(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	fake := `#!/bin/sh
set -eu
s=$PASSWORD_STORE_DIR
case $1 in
show) cat "$s/$2.gpg" ;;
insert) mkdir -p "$(dirname "$s/$4.gpg")"; cat >"$s/$4.gpg" ;;
rm) rm -f "$s/$3.gpg" ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "pass"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PASSWORD_STORE_DIR", filepath.Join(dir, "store"))
	script, err := filepath.Abs("../../docs/examples/pass-backend.sh")
	if err != nil {
		t.Fatal(err)
	}
	cmd := []string{script}
	e, err := NewExec("pass", config.ExecBackendConfig{
		Commands:   config.ExecCommands{Get: cmd, List: cmd, Store: cmd, Delete: cmd},
		ListFormat: "json",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ref := Ref{AttrType: "api-token", AttrService: "api.example.com", AttrID: "example/api"}
	if err := e.Store(ctx, ref, "", secret.FromString("tok\nsecond line"), false); err != nil {
		t.Fatal(err)
	}
	if err := e.Store(ctx, ref, "", secret.FromString("x"), false); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate store: %v", err)
	}
	items, err := e.Enumerate(ctx)
	if err != nil || len(items) != 1 || items[0].Attrs[AttrService] != "api.example.com" || items[0].Attrs[AttrKey] != "example/api" {
		t.Fatalf("%+v %v", items, err)
	}
	v, err := e.Get(ctx, items[0].Attrs)
	if err != nil || v.Reveal() != "tok\nsecond line" {
		t.Errorf("%q %v", v.Reveal(), err)
	}
	if err := DefineType(ctx, e, types.Def{Name: "my-type", Fields: map[string]types.Field{"token": {Secret: true}}}); err != nil {
		t.Fatal(err)
	}
	if defs, problems, err := StoredTypes(ctx, e); err != nil || len(problems) != 0 || len(defs) != 1 {
		t.Errorf("%+v %v %v", defs, problems, err)
	}
	if err := e.Delete(ctx, items[0].Attrs); err != nil {
		t.Fatal(err)
	}
	if items, _ := e.Enumerate(ctx); len(items) != 1 {
		t.Errorf("after delete: %+v", items)
	}
}
