package triage

import (
	"context"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

func TestReservedAttributesRefused(t *testing.T) {
	ctx := context.Background()
	mgr, _ := setup(t)
	for _, attrs := range []map[string]string{
		{"agent-secrets-kind": "pending"},
		{"xdg:schema": "x"},
	} {
		if _, err := mgr.Submit(ctx, StoreRequest{Type: "api-token", Service: "s", Reason: "r", Requester: "a",
			Attributes: attrs, Values: secret.Fields{"token": secret.FromString("tok-123456")}}); err == nil {
			t.Errorf("accepted %v", attrs)
		}
	}
	rec, err := mgr.Submit(ctx, StoreRequest{Type: "api-token", Service: "s", Reason: "r", Requester: "a",
		Values: secret.Fields{"token": secret.FromString("tok-123456")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, rec.ID, "b", ApproveOptions{Attributes: map[string]string{"agent-secrets-id": "x"}}); err == nil {
		t.Error("reviewer set a reserved attribute")
	}
}

func TestGCLeavesOtherOwnersQuarantine(t *testing.T) {
	ctx := context.Background()
	mgr, m := setup(t)
	foreign := backend.Ref{backend.AttrKind: backend.KindPending, backend.AttrPending: "p-0123456789abcdef",
		backend.AttrField: "token", backend.AttrOwner: "someone-else"}
	m.Put("other", foreign, "v")
	mine := mgr.quarantineRef("p-fedcba9876543210", "token")
	m.Put("orphan", mine, "v")
	if _, _, err := mgr.GC(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(ctx, foreign); err != nil {
		t.Error("deleted another state directory's quarantined value")
	}
	if _, err := m.Get(ctx, mine); err == nil {
		t.Error("kept an orphaned quarantined value")
	}
}

func TestOverwriteReplacesDiscoveredEntry(t *testing.T) {
	ctx := context.Background()
	mgr, m := setup(t)
	// A self-described item already holds id "deploy".
	old := backend.Ref{backend.AttrType: "api-token", backend.AttrService: "old.example.com", backend.AttrID: "deploy",
		backend.AttrField: "token", "extra": "1"}
	m.Put("old", old, "old-token")
	rebuild(t, mgr, m)
	rec, err := mgr.Submit(ctx, StoreRequest{Type: "api-token", Service: "api.example.com", Reason: "rotate", ProposedID: "deploy",
		Requester: "a", Values: secret.Fields{"token": secret.FromString("new-token")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Approve(ctx, rec.ID, "b", ApproveOptions{Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	rebuild(t, mgr, m)
	r, err := mgr.Catalog.Resolve(catalog.Query{ID: "deploy"})
	if err != nil {
		t.Fatal(err)
	}
	vals, err := mgr.Catalog.Fetch(ctx, r)
	if err != nil || vals["token"].Reveal() != "new-token" {
		t.Fatalf("%v %v", err, vals)
	}
	if _, err := m.Get(ctx, old); err == nil {
		t.Error("the replaced entry's item is still there")
	}
}
