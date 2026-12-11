package triage

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/chigopher/pathlib"
	"github.com/spf13/afero"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

func setup(t *testing.T) (*Manager, *backend.Memory) {
	t.Helper()
	cfg, err := config.Parse("version: 1\nbackends:\n  kr: {kind: memory}\n")
	if err != nil {
		t.Fatal(err)
	}
	m := backend.NewMemory("kr")
	c, err := catalog.Build(context.Background(), cfg, map[string]backend.Backend{"kr": m})
	if err != nil {
		t.Fatal(err)
	}
	return &Manager{Fs: afero.NewMemMapFs(), Dir: "/state", Policy: "triage", TypePolicy: "allow", StoreBackend: "kr", TypeBackend: "kr",
		TTL: 7 * 24 * time.Hour, Catalog: c}, m
}

func rebuild(t *testing.T, mgr *Manager, m *backend.Memory) {
	t.Helper()
	cfg, _ := config.Parse("version: 1\nbackends:\n  kr: {kind: memory}\n")
	c, err := catalog.Build(context.Background(), cfg, map[string]backend.Backend{"kr": m})
	if err != nil {
		t.Fatal(err)
	}
	mgr.Catalog = c
}

func TestStoreTriageFlow(t *testing.T) {
	ctx := context.Background()
	mgr, m := setup(t)
	rec, err := mgr.Submit(ctx, StoreRequest{
		Type: "api-token", Service: "api.example.com", Reason: "generated deploy token",
		ProposedID: "deploy", Requester: "client|session:A",
		Values: secret.Fields{"token": secret.FromString("tok-123456"), "header": secret.FromString("X-Key")},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Quarantined values are not in the catalog.
	rebuild(t, mgr, m)
	if _, err := mgr.Catalog.Resolve(catalog.Query{Type: "api-token", Service: "api.example.com"}); err == nil {
		t.Fatal("pending value is usable before approval")
	}
	if _, err := mgr.Approve(ctx, rec.ID, "other|session:A", ApproveOptions{}); err == nil || !strings.Contains(err.Error(), "own request") {
		t.Fatalf("self-approval: %v", err)
	}
	rec, err = mgr.Approve(ctx, rec.ID, "reviewer|session:B", ApproveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != StatusApproved || rec.FinalID != "deploy" || strings.Contains(rec.Usage, "tok-123456") {
		t.Fatalf("%+v", rec)
	}
	rebuild(t, mgr, m)
	r, err := mgr.Catalog.Resolve(catalog.Query{Type: "api-token", Service: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	vals, err := mgr.Catalog.Fetch(ctx, r)
	if err != nil || vals["token"].Reveal() != "tok-123456" || vals["header"].Reveal() != "X-Key" {
		t.Fatalf("%v %v", err, vals)
	}
	items, _ := m.Enumerate(ctx)
	for _, it := range items {
		if it.Attrs[backend.AttrKind] == backend.KindPending {
			t.Fatal("quarantine left behind")
		}
	}
	// A second store to the same id is refused without overwrite.
	rec2, err := mgr.Submit(ctx, StoreRequest{Type: "api-token", Service: "api.example.com", Reason: "rotate", ProposedID: "deploy",
		Requester: "client|session:A", Values: secret.Fields{"token": secret.FromString("tok-999999")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, rec2.ID, "reviewer|session:B", ApproveOptions{}); err == nil {
		t.Fatal("overwrote without --overwrite")
	}
	if _, err := mgr.Reject(ctx, rec2.ID, "reviewer|session:B", "not needed"); err != nil {
		t.Fatal(err)
	}
}

func TestStoreWithNewType(t *testing.T) {
	ctx := context.Background()
	mgr, m := setup(t)
	def := &types.Def{Name: "example.com/widget-key", Fields: map[string]types.Field{"key": {Secret: true}, "account": {}},
		Fallbacks: []types.Fallback{{Type: "api-token", Project: map[string]string{"token": "key"}}}}
	if _, err := mgr.Submit(ctx, StoreRequest{Type: def.Name, Service: "w.example.com", Reason: "r", Requester: "a",
		Values: secret.Fields{"key": secret.FromString("k-1234")}}); err == nil {
		t.Fatal("store of an unknown type without a definition was accepted")
	}
	rec, err := mgr.Submit(ctx, StoreRequest{Type: def.Name, Service: "w.example.com", Reason: "r", Requester: "a", TypeDef: def,
		Values: secret.Fields{"key": secret.FromString("k-1234"), "account": secret.FromString("acme")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, rec.ID, "b", ApproveOptions{}); err != nil {
		t.Fatal(err)
	}
	rebuild(t, mgr, m)
	r, err := mgr.Catalog.Resolve(catalog.Query{Type: "api-token", Service: "w.example.com"})
	if err != nil || r.Entry.Type != def.Name {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestExpiry(t *testing.T) {
	ctx := context.Background()
	mgr, m := setup(t)
	rec, err := mgr.Submit(ctx, StoreRequest{Type: "passphrase", Service: "disk", Reason: "r", Requester: "a",
		Values: secret.Fields{"secret": secret.FromString("pw-123456")}})
	if err != nil {
		t.Fatal(err)
	}
	mgr.Now = func() time.Time { return time.Now().Add(8 * 24 * time.Hour) }
	expired, _, err := mgr.GC(ctx)
	if err != nil || expired != 1 {
		t.Fatalf("%v %d", err, expired)
	}
	got, _ := mgr.Get(rec.ID)
	if got.Status != StatusExpired {
		t.Fatal(got.Status)
	}
	items, _ := m.Enumerate(ctx)
	if len(items) != 0 {
		t.Fatalf("values left: %v", items)
	}
}

func TestStateFilesArePrivate(t *testing.T) {
	mgr, _ := setup(t)
	rec, err := mgr.Submit(context.Background(), StoreRequest{Type: "api-token", Service: "example.com",
		Reason: "test", Values: secret.Fields{"token": secret.FromString("tok-123456")}, Requester: "a"})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := mgr.path(rec.ID)
	fi, err := p.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("record mode %v, want 0600", fi.Mode().Perm())
	}
	data, _ := p.ReadFile()
	if strings.Contains(string(data), "tok-123456") {
		t.Error("value written to the record")
	}
	if ok, _ := pathlib.NewPath(p.String()+".tmp", pathlib.PathWithAfero(mgr.Fs)).Exists(); ok {
		t.Error("temporary file left behind")
	}
	rr := &RequestRecord{Status: "pending"}
	rr.ID = NewRequestID()
	if err := mgr.SaveRequest(rr); err != nil {
		t.Fatal(err)
	}
	got, err := mgr.GetRequest(rr.ID)
	if err != nil || got.Status != "pending" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := mgr.GetRequest("r-../../etc"); err == nil {
		t.Error("path-like request id accepted")
	}
}
