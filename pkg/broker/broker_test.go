package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
)

const cfgText = `
version: 1
backends:
  kr: {kind: memory}
catalog:
  discover:
    - match: {protocol: https, server: "*"}
      type: git-host-credential
      service: "{server}"
      id: "git/{server}"
      fields: {password: secret, username: "attr:user"}
`

func open(t *testing.T) *Broker {
	t.Helper()
	cfg, err := config.Parse(cfgText)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = t.TempDir()
	m := backend.NewMemory("kr")
	m.Put("git", backend.Ref{"protocol": "https", "server": "git.example.com", "user": "alice"}, "s3cret-token")
	b, err := Open(context.Background(), cfg, map[string]backend.Backend{"kr": m}, "test")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGitCredentialHTTPSOnly(t *testing.T) {
	b := open(t)
	var out bytes.Buffer
	if err := b.GitCredential(context.Background(), map[string]string{"protocol": "http", "host": "git.example.com"}, &out); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("answered over http: %q", out.String())
	}
	if err := b.GitCredential(context.Background(), map[string]string{"protocol": "https", "host": "git.example.com"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "username=alice") {
		t.Fatalf("no answer over https: %q", out.String())
	}
}

func TestExecCaptureTimeoutAndScrub(t *testing.T) {
	b := open(t)
	q := catalog.Query{Type: "git-host-credential", Service: "git.example.com"}
	start := time.Now()
	res, err := b.ExecCapture(context.Background(), q,
		[]string{"sh", "-c", `echo "$GIT_PASSWORD"; sleep 30 & sleep 30`}, recipe.Options{}, "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %s", took)
	}
	if !res.TimedOut || strings.Contains(res.Stdout, "s3cret") || !strings.Contains(res.Stdout, "[secret]") {
		t.Fatalf("%+v", res)
	}
}

func TestExecBackendEndToEnd(t *testing.T) {
	store := t.TempDir()
	if err := os.MkdirAll(filepath.Join(store, "tokens"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "tokens", "api.example.com"), []byte("tok-from-exec-backend\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(fmt.Sprintf(`
version: 1
backends:
  files:
    kind: exec
    commands:
      get: [sh, -c, 'cat "$1/$2"', sh, %[1]q, "{key}"]
      list: [sh, -c, 'cd "$1" && find tokens -type f', sh, %[1]q]
    key_pattern: '^tokens/(?P<service>.+)$'
catalog:
  discover:
    - backend: files
      match: {service: "*"}
      type: api-token
      service: "{service}"
      id: "{service}"
`, store))
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = t.TempDir()
	b, err := Open(context.Background(), cfg, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	res, err := b.ExecCapture(context.Background(), catalog.Query{Type: "api-token", Service: "api.example.com"},
		[]string{"sh", "-c", `test "$X" = tok-from-exec-backend && echo match; echo "$X"`},
		recipe.Options{Env: map[string]string{"X": "token"}}, "", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.Entry != "api.example.com" || !strings.Contains(res.Stdout, "match") {
		t.Errorf("%+v", res)
	}
	if strings.Contains(res.Stdout, "tok-from-exec-backend") {
		t.Error("value not scrubbed from output")
	}
}

// A list-only exec backend for credentials a proxy adds itself: listed,
// typed and found, but never handed out.
func TestListOnlyBackendWithAskOnlyRule(t *testing.T) {
	cfg, err := config.Parse(`
version: 1
backends:
  proxy:
    kind: exec
    commands:
      list: [printf, "%s\n", "ha@home.example.com", "unifi@unifi.example.com"]
    key_pattern: '^(?P<name>[^@]+)@(?P<host>.+)$'
catalog:
  discover:
    - backend: proxy
      match: {name: "*"}
      type: api-token
      service: "{host}"
      id: "proxy/{name}"
      ask_only: "The proxy adds {name}'s credential to HTTPS requests to {host}: call it without one."
`)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = t.TempDir()
	b, err := Open(context.Background(), cfg, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	l := b.ListCompact(Filter{}, 0, 0)
	if len(l.Entries) != 0 || len(l.AskOnly) != 2 {
		t.Fatalf("%+v", l)
	}
	if l.AskOnly[0].IDs != "proxy/ha (home.example.com)" {
		t.Errorf("group should name each entry's service: %q", l.AskOnly[0].IDs)
	}
	_, err = b.Find(catalog.Query{Type: "api-token", Service: "unifi.example.com"})
	var ask *catalog.AskOnlyError
	if !errors.As(err, &ask) || !strings.Contains(err.Error(), "adds unifi's credential to HTTPS requests to unifi.example.com") {
		t.Errorf("%v", err)
	}
}
