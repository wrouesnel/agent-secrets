package broker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/catalog"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
	"github.com/wrouesnel/agent-secrets/pkg/triage"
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
	res := b.ListCompact(Filter{}, 0, 0)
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
	if l := b.ListCompact(Filter{}, 0, 0); !l.Entries[0].Broken {
		t.Errorf("list: %+v", l)
	}
}

func TestMarks(t *testing.T) {
	b := open(t)
	ctx := context.Background()
	if _, err := b.Mark(ctx, "nope", triage.Mark{Broken: true}, false); err == nil {
		t.Error("marked a missing entry")
	}
	if _, err := b.Mark(ctx, "git/git.example.com", triage.Mark{}, false); err == nil {
		t.Error("empty mark accepted")
	}
	e, err := b.Mark(ctx, "git/git.example.com", triage.Mark{Broken: true, Note: "revoked"}, false)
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
	if e, err := b.Mark(ctx, "git/git.example.com", triage.Mark{}, true); err != nil || e.Broken || e.Note != "" {
		t.Errorf("clear: %+v %v", e, err)
	}
}

// openFiles opens a broker over a files backend holding a token for each
// of several services.
func openFiles(t *testing.T) *Broker {
	t.Helper()
	dir := t.TempDir()
	for _, svc := range []string{"a.example.com", "b.example.com", "c.example.org"} {
		if err := os.WriteFile(filepath.Join(dir, svc), []byte("tok-"+svc+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := config.Parse(`
version: 1
backends:
  files:
    kind: files
    path: ` + dir + `
    key_pattern: '^(?P<host>[^/]+)$'
catalog:
  discover:
    - backend: files
      match: {host: "*"}
      type: api-token
      service: "{host}"
      id: "files/{host}"
`)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = t.TempDir()
	b, err := Open(context.Background(), cfg, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestFilesBackendThroughBroker(t *testing.T) {
	b := openFiles(t)
	r, err := b.Find(catalog.Query{Type: "api-token", Service: "b.example.com"})
	if err != nil || r.Entry.ID != "files/b.example.com" {
		t.Fatalf("%+v %v", r, err)
	}
	res, err := b.ExecCapture(context.Background(), catalog.Query{ID: "files/b.example.com"},
		[]string{"sh", "-c", `[ "$API_TOKEN" = tok-b.example.com ] && echo match`}, recipe.Options{}, "", 0)
	if err != nil || !strings.Contains(res.Stdout, "match") {
		t.Errorf("%+v %v", res, err)
	}
}

func TestListLimitAndFilters(t *testing.T) {
	b := openFiles(t)
	all := b.ListCompact(Filter{}, 0, 0)
	if all.Total < 2 || all.More != "" || all.Summary != nil {
		t.Fatalf("unlimited: %+v", all)
	}
	page := b.ListCompact(Filter{}, 1, 0)
	if len(page.Entries) != 1 || page.Total != all.Total || page.More == "" || page.Summary == nil {
		t.Fatalf("limited: %+v", page)
	}
	n := 0
	for _, c := range page.Summary.Backends {
		n += c
	}
	if n != all.Total {
		t.Errorf("summary counts %d of %d", n, all.Total)
	}
	next := b.ListCompact(Filter{}, 1, 1)
	if len(next.Entries) != 1 || next.Entries[0].ID == page.Entries[0].ID {
		t.Errorf("second page: %+v", next)
	}
	// Every word must match, in any field.
	first := all.Entries[0]
	words := first.Type + " " + first.ID
	if got := b.ListCompact(Filter{Query: words}, 0, 0); got.Total == 0 {
		t.Errorf("query %q matched nothing", words)
	}
	if got := b.ListCompact(Filter{Query: first.ID + " no-such-word"}, 0, 0); got.Total != 0 {
		t.Errorf("all words not required: %+v", got)
	}
	if got := b.ListCompact(Filter{Backend: "no-such-backend"}, 0, 0); got.Total != 0 {
		t.Errorf("backend filter: %+v", got)
	}
}

func TestAskOnlyMark(t *testing.T) {
	b := open(t)
	ctx := context.Background()
	if _, err := b.Mark(ctx, "git/git.example.com", triage.Mark{AskOnly: "use the proxy"}, false); err != nil {
		t.Fatal(err)
	}
	l := b.ListCompact(Filter{}, 0, 0)
	if len(l.Entries) != 0 || len(l.AskOnly) != 1 || l.AskOnly[0].Note != "use the proxy" {
		t.Errorf("%+v", l)
	}
	_, err := b.Exec(ctx, catalog.Query{ID: "git/git.example.com"}, []string{"true"}, recipe.Options{}, "", recipe.Stdio{})
	var ask *catalog.AskOnlyError
	if !errors.As(err, &ask) {
		t.Errorf("ask-only entry ran: %v", err)
	}
	if _, err := b.Mark(ctx, "git/git.example.com", triage.Mark{}, true); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, catalog.Query{ID: "git/git.example.com"}, []string{"true"}, recipe.Options{}, "", recipe.Stdio{}); err != nil {
		t.Errorf("after clear: %v", err)
	}
}
