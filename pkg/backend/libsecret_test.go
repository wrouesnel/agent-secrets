package backend

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// TestLibsecretLive runs against the real session keyring, touching only a
// dummy item it creates. Set AGENT_SECRETS_LIVE_KEYRING=1 to run it.
func TestLibsecretLive(t *testing.T) {
	if os.Getenv("AGENT_SECRETS_LIVE_KEYRING") == "" {
		t.Skip("set AGENT_SECRETS_LIVE_KEYRING=1 to test against the session keyring")
	}
	ctx := context.Background()
	l := NewLibsecret("keyring", "")
	defer l.Close()
	ref := Ref{"agent-secrets-test": "live", "field": "token"}
	_ = l.Delete(ctx, ref)
	if err := l.Store(ctx, ref, "agent-secrets live test", secret.FromString("dummy-value"), false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Delete(ctx, ref) }()
	if err := l.Store(ctx, ref, "again", secret.FromString("x"), false); !errors.Is(err, ErrExists) {
		t.Fatalf("store without replace: got %v, want ErrExists", err)
	}
	v, err := l.Get(ctx, Ref{"agent-secrets-test": "live"})
	if err != nil || v.Reveal() != "dummy-value" {
		t.Fatalf("get: %v", err)
	}
	items, err := l.Enumerate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, it := range items {
		if Matches(it.Attrs, ref) {
			found = true
		}
	}
	if !found || len(items) < 1 {
		t.Fatal("enumerate didn't list the test item")
	}
	// Type definitions round-trip through the keyring.
	def := types.Def{Name: "example.com/live-test", Fields: map[string]types.Field{"x": {Secret: true}}}
	tref := Ref{AttrKind: KindType, AttrType: def.Name}
	_ = l.Delete(ctx, tref)
	if err := DefineType(ctx, l, def); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Delete(ctx, tref) }()
	defs, problems, err := StoredTypes(ctx, l)
	if err != nil || len(problems) > 0 {
		t.Fatal(err, problems)
	}
	ok := false
	for _, d := range defs {
		if d.Name == def.Name && d.Fields["x"].Secret {
			ok = true
		}
	}
	if !ok {
		t.Fatal("type definition not read back")
	}
}
