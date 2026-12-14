package broker

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
)

func TestIDPattern(t *testing.T) {
	many := []string{"k/a", "k/b", "k/c", "k/d", "k/e", "k/f", "k/g"}
	cases := map[string][]string{
		"a/b":                       {"a/b"},
		"alpha, beta":               {"beta", "alpha"},
		"v/x, v/y":                  {"v/y", "v/x"},
		"k/*":                       many,
		"a, b, c, d, e, and 2 more": {"a", "b", "c", "d", "e", "f", "g"},
	}
	for want, ids := range cases {
		if got := idPattern(ids); got != want {
			t.Errorf("idPattern(%v) = %q, want %q", ids, got, want)
		}
	}
}

func TestCompactViews(t *testing.T) {
	b := open(t)
	res := b.ListCompact("", "", "")
	if len(res.Entries) != 1 || res.Entries[0].ID != "git/git.example.com" || res.Entries[0].Type != "git-host-credential" {
		t.Fatalf("%+v", res)
	}
	f, err := b.FindCompact(catalog.Query{Type: "git-host-credential", Service: "git.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if f.ID != "git/git.example.com" || !strings.Contains(f.Exec, "exec '#git/git.example.com'") || f.Git == "" || len(f.Vars) == 0 {
		t.Errorf("%+v", f)
	}
}

func TestExecScrubsPipedOutput(t *testing.T) {
	b := open(t)
	var out, errb bytes.Buffer
	code, err := b.Exec(context.Background(), catalog.Query{ID: "git/git.example.com"},
		[]string{"sh", "-c", `printf 'out:%s\n' "$GIT_PASSWORD"; printf 'err:%s' "$GIT_PASSWORD" >&2`},
		recipe.Options{}, "", recipe.Stdio{Out: &out, Err: &errb})
	if err != nil || code != 0 {
		t.Fatal(code, err)
	}
	if strings.Contains(out.String()+errb.String(), "s3cret-token") {
		t.Fatalf("value in output: %q %q", out.String(), errb.String())
	}
	if out.String() != "out:[secret]\n" || errb.String() != "err:[secret]" {
		t.Errorf("%q %q", out.String(), errb.String())
	}
}

func TestBrokenEntryWarns(t *testing.T) {
	b := open(t)
	e := b.Catalog.Find("git/git.example.com")
	e.Broken, e.Note = true, "token revoked"
	var errb bytes.Buffer
	if _, err := b.Exec(context.Background(), catalog.Query{ID: e.ID}, []string{"true"}, recipe.Options{}, "",
		recipe.Stdio{Out: &bytes.Buffer{}, Err: &errb}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), "marked broken: token revoked") {
		t.Errorf("exec stderr %q", errb.String())
	}
	if f, err := b.FindCompact(catalog.Query{ID: e.ID}); err != nil || !strings.Contains(f.Warning, "token revoked") {
		t.Errorf("find: %+v %v", f, err)
	}
	if l := b.ListCompact("", "", ""); !l.Entries[0].Broken {
		t.Errorf("list: %+v", l)
	}
}

func TestMarks(t *testing.T) {
	b := open(t)
	ctx := context.Background()
	if _, err := b.Mark(ctx, "nope", true, "", false); err == nil {
		t.Error("marked a missing entry")
	}
	if _, err := b.Mark(ctx, "git/git.example.com", false, "", false); err == nil {
		t.Error("empty mark accepted")
	}
	e, err := b.Mark(ctx, "git/git.example.com", true, "revoked", false)
	if err != nil || !e.Broken || e.Note != "revoked" {
		t.Fatalf("%+v %v", e, err)
	}
	// It survives a refresh, as other sessions would see it.
	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := b.Catalog.Find("git/git.example.com"); !got.Broken || got.Note != "revoked" {
		t.Errorf("after refresh: %+v", got)
	}
	if e, err := b.Mark(ctx, "git/git.example.com", false, "", true); err != nil || e.Broken || e.Note != "" {
		t.Errorf("clear: %+v %v", e, err)
	}
}
