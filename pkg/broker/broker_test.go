package broker

import (
	"bytes"
	"context"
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
