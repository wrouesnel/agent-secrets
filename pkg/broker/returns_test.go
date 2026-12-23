package broker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/channel"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
)

// openReturning opens a broker over an empty files backend, with exec
// channels that print an answer for agent-secrets to store: the single
// value channel for api-token, the JSON one for username-password, and one
// whose script prints its form fields (to check {fields...}).
func openReturning(t *testing.T) (*Broker, string) {
	t.Helper()
	dir := t.TempDir()
	fieldsOut := filepath.Join(t.TempDir(), "fields")
	cfg, err := config.Parse(`
version: 1
backends:
  files:
    kind: files
    path: ` + dir + `
channels:
  value:
    kind: exec
    returns: value
    command: [sh, -c, "printf 'tok-123\n'"]
  form:
    kind: exec
    returns: json
    command: [sh, -c, 'printf "%s\n" "$@" > ` + fieldsOut + `; printf "{\"username\":\"alice\",\"password\":\"pw-456\"}"', sh, "{fields...}"]
  empty:
    kind: exec
    returns: value
    command: [sh, -c, "exit 0"]
request:
  channels: [form]
  by_type:
    api-token: [value]
    passphrase: [empty, value]
store:
  backend: files
`)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = t.TempDir()
	b, err := Open(context.Background(), cfg, nil, "agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b, fieldsOut
}

func TestReturningChannelStores(t *testing.T) {
	b, fieldsOut := openReturning(t)
	ctx := context.Background()

	rec, err := b.RequestSecret(ctx, SecretRequest{Type: "api-token", Service: "api.example.com", Reason: "test"})
	if err != nil || rec.Status != channel.StatusStored {
		t.Fatalf("%+v %v", rec, err)
	}
	res, err := b.ExecCapture(ctx, catalog.Query{Type: "api-token", Service: "api.example.com"},
		[]string{"sh", "-c", `[ "$API_TOKEN" = tok-123 ] && echo match`}, recipe.Options{}, "", 0)
	if err != nil || !strings.Contains(res.Stdout, "match") {
		t.Errorf("value answer: %+v %v", res, err)
	}

	rec, err = b.RequestSecret(ctx, SecretRequest{Type: "username-password", Service: "db.example.com", Reason: "test"})
	if err != nil || rec.Status != channel.StatusStored {
		t.Fatalf("%+v %v", rec, err)
	}
	r, err := b.Find(catalog.Query{Type: "username-password", Service: "db.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if f := r.Entry.Fields["username"]; !f.IsLiteral || f.Literal != "alice" {
		t.Errorf("username stored as %+v", f)
	}
	res, err = b.ExecCapture(ctx, catalog.Query{ID: r.Entry.ID},
		[]string{"sh", "-c", `[ "$PASSWORD" = pw-456 ] && echo match`}, recipe.Options{}, "", 0)
	if err != nil || !strings.Contains(res.Stdout, "match") {
		t.Errorf("json answer: %+v %v", res, err)
	}
	fields, err := os.ReadFile(fieldsOut)
	if err != nil || string(fields) != "password:secret\nusername\n" {
		t.Errorf("{fields...} gave %q %v", fields, err)
	}

	// An empty answer fails that channel; the next one is tried.
	rec, err = b.RequestSecret(ctx, SecretRequest{Type: "passphrase", Service: "disk", Reason: "test"})
	if err != nil || rec.Status != channel.StatusStored || len(rec.Results) != 2 || rec.Results[0].Status != channel.StatusFailed {
		t.Fatalf("%+v %v", rec, err)
	}

	// No overwrite: a second answer for the same entry isn't stored.
	if _, err := b.RequestSecret(ctx, SecretRequest{Type: "api-token", Service: "api.example.com", Reason: "again"}); err == nil {
		t.Error("a request for an existing secret was sent")
	}
}

func TestReturningChannelValidation(t *testing.T) {
	for _, yaml := range []string{
		"channels: {c: {kind: exec, returns: maybe, command: [x]}}",
		"channels: {c: {kind: exec, returns: value, stores: true, command: [x]}}",
	} {
		if _, err := config.Parse("version: 1\n" + yaml); err == nil {
			t.Errorf("accepted: %s", yaml)
		}
	}
}
