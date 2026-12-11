package triage

import (
	"context"
	"strings"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/channel"
	"github.com/wrouesnel/agent-secrets/pkg/secret"
)

func TestShape(t *testing.T) {
	sh := ShapeOf(secret.FromString("ghp_" + strings.Repeat("aB3", 12)))
	if sh.Length != 40 || sh.KnownPrefix != "ghp_" || strings.Join(sh.Classes, ",") != "lowercase,uppercase,digits,symbols" {
		t.Fatalf("%+v", sh)
	}
	if s := ShapeOf(secret.FromString("hunter2 ")).Summary(); !strings.Contains(s, "no known token prefix") || !strings.Contains(s, "whitespace") {
		t.Fatal(s)
	}
	if ShapeOf(secret.FromString("sk-or-v1-abc")).LooksLike != "OpenRouter API key" {
		t.Fatal("longest prefix should win")
	}
}

func TestReviewMaterialAndVerify(t *testing.T) {
	ctx := context.Background()
	mgr, _ := setup(t)
	rec, err := mgr.Submit(ctx, StoreRequest{
		Type: "github-pat", Service: "github.com", Reason: "bot token", Use: "gh pr create in CI",
		Requester: "a", Attributes: map[string]string{"service": "github-pat", "user": "bot"},
		Values: secret.Fields{"token": secret.FromString("ghp_" + strings.Repeat("x", 36))},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Use == "" || rec.Shapes["token"].KnownPrefix != "ghp_" || rec.ProposedAttrs["user"] != "bot" ||
		rec.ProposedAttrs[backend.AttrID] != "github-pat/github.com" || rec.ProposedLookup == "" {
		t.Fatalf("%+v", rec)
	}
	msg := channel.Message(channel.Request{ID: rec.ID, Kind: channel.KindStoreReview, Type: rec.Type, Use: rec.Use,
		Attributes: rec.ProposedAttrs, Shapes: map[string]string{"token": rec.Shapes["token"].Summary()}})
	for _, want := range []string{"Intended use: gh pr create", "Would be stored under:", "user bot", `starts with "ghp_"`, "triage verify " + rec.ID} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}

	code, err := mgr.Verify(ctx, rec.ID, "b", map[string]string{"TOK": ""}, []string{"sh", "-c", `case "$TOK" in ghp_*) echo "$TOK"; exit 0;; *) exit 5;; esac`}, 0)
	if err != nil || code != 0 {
		t.Fatalf("%v %d", err, code)
	}
	code, err = mgr.Verify(ctx, rec.ID, "b", map[string]string{"TOK": "token"}, []string{"sh", "-c", `test "$TOK" = wrong`}, 0)
	if err != nil || code != 1 {
		t.Fatalf("%v %d", err, code)
	}
	got, _ := mgr.Get(rec.ID)
	if len(got.Verifications) != 2 || got.Verifications[1].ExitCode != 1 || got.Verifications[0].Command != "sh" {
		t.Fatalf("%+v", got.Verifications)
	}
	got, err = mgr.Approve(ctx, rec.ID, "b", ApproveOptions{})
	if err != nil || got.ReviewedAt == nil || got.Reviewer != "b" {
		t.Fatalf("%v %+v", err, got)
	}
	if _, err := mgr.Verify(ctx, rec.ID, "b", map[string]string{"TOK": ""}, []string{"true"}, 0); err == nil {
		t.Fatal("verify after approval should fail")
	}
}
