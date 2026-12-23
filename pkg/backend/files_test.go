package backend

import (
	"context"
	"errors"
	"testing"

	"github.com/spf13/afero"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

func newFilesTest(t *testing.T, key, pattern string) (*Files, afero.Fs) {
	t.Helper()
	fsys := afero.NewMemMapFs()
	f, err := NewFiles("files", fsys, "/secrets", key, pattern)
	if err != nil {
		t.Fatal(err)
	}
	return f, fsys
}

func TestFilesFindsPlainFiles(t *testing.T) {
	ctx := context.Background()
	f, fsys := newFilesTest(t, "", `^(?P<service>[^/]+)/(?P<user>[^/]+)$`)
	_ = afero.WriteFile(fsys, "/secrets/github.com/alice", []byte("tok-alice\n"), 0o600)
	_ = afero.WriteFile(fsys, "/secrets/plain", []byte("v"), 0o600)
	_ = afero.WriteFile(fsys, "/secrets/.hidden", []byte("x"), 0o600)
	_ = afero.WriteFile(fsys, "/secrets/.git/config", []byte("x"), 0o600)
	items, err := f.Enumerate(ctx)
	if err != nil || len(items) != 2 {
		t.Fatalf("%+v %v", items, err)
	}
	if a := items[0].Attrs; a[AttrKey] != "github.com/alice" || a["service"] != "github.com" || a["user"] != "alice" {
		t.Errorf("%+v", a)
	}
	v, err := f.Get(ctx, Ref{"service": "github.com"})
	if err != nil || v.Reveal() != "tok-alice" {
		t.Errorf("%q %v", v.Reveal(), err)
	}
	if _, err := f.Get(ctx, Ref{"service": "nope"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("%v", err)
	}
	// A missing directory is an empty store.
	g, _ := NewFiles("g", fsys, "/nowhere", "", "")
	if items, err := g.Enumerate(ctx); err != nil || len(items) != 0 {
		t.Errorf("%v %v", items, err)
	}
}

func TestFilesStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	f, fsys := newFilesTest(t, "", "")
	ref := Ref{AttrType: "api-token", AttrService: "api.example.com", AttrID: "example/api"}
	if err := f.Store(ctx, ref, "Example", secret.FromString("s3cret"), false); err != nil {
		t.Fatal(err)
	}
	if data, _ := afero.ReadFile(fsys, "/secrets/example/api"); string(data) != "s3cret" {
		t.Errorf("file holds %q", data)
	}
	if st, _ := fsys.Stat("/secrets/example/api"); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if err := f.Store(ctx, ref, "Example", secret.FromString("other"), false); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if err := f.Store(ctx, ref, "Example", secret.FromString("new"), true); err != nil {
		t.Fatal(err)
	}
	v, err := f.Get(ctx, ref)
	if err != nil || v.Reveal() != "new" {
		t.Errorf("%q %v", v.Reveal(), err)
	}
	// A different item that would get the same name gets another one.
	other := Ref{AttrType: "opaque", AttrID: "example/api"}
	if err := f.Store(ctx, other, "", secret.FromString("o"), false); err != nil {
		t.Fatal(err)
	}
	if data, _ := afero.ReadFile(fsys, "/secrets/example/api-2"); string(data) != "o" {
		t.Errorf("collision file holds %q", data)
	}
	if v, _ := f.Get(ctx, ref); v.Reveal() != "new" {
		t.Errorf("first item overwritten: %q", v.Reveal())
	}
	if err := f.Delete(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get(ctx, ref); !errors.Is(err, ErrNotFound) {
		t.Errorf("after delete: %v", err)
	}
	// Directories emptied by a delete go too; ones still holding items stay.
	pending := Ref{AttrKind: KindPending, AttrPending: "p-1", AttrField: "token"}
	if err := f.Store(ctx, pending, "", secret.FromString("q"), false); err != nil {
		t.Fatal(err)
	}
	if err := f.Delete(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if ok, _ := afero.DirExists(fsys, "/secrets/.agent-secrets/pending/p-1"); ok {
		t.Error("empty pending directory left behind")
	}
	if ok, _ := afero.Exists(fsys, "/secrets/example/api-2"); !ok {
		t.Error("a delete removed another item")
	}
}

func TestFilesKeyTemplateAndTypes(t *testing.T) {
	ctx := context.Background()
	f, fsys := newFilesTest(t, "{agent-secrets-service}/{agent-secrets-type}", "")
	ref := Ref{AttrType: "github-pat", AttrService: "github.com"}
	if err := f.Store(ctx, ref, "", secret.FromString("t"), false); err != nil {
		t.Fatal(err)
	}
	if ok, _ := afero.Exists(fsys, "/secrets/github.com/github-pat"); !ok {
		t.Error("key template not used")
	}
	if v, err := f.Get(ctx, ref); err != nil || v.Reveal() != "t" {
		t.Errorf("%q %v", v.Reveal(), err)
	}
	// Type definitions need attributes no template covers: they go in a
	// hidden directory and the index.
	if err := DefineType(ctx, f, types.Def{Name: "my-type", Fields: map[string]types.Field{"token": {Secret: true}}}); err != nil {
		t.Fatal(err)
	}
	defs, problems, err := StoredTypes(ctx, f)
	if err != nil || len(problems) != 0 || len(defs) != 1 || defs[0].Name != "my-type" {
		t.Errorf("%+v %v %v", defs, problems, err)
	}
	// Unsafe characters in attribute values don't make paths.
	if err := f.Store(ctx, Ref{AttrType: "x", AttrService: "../etc"}, "", secret.FromString("t"), false); err != nil {
		t.Fatal(err)
	}
	if ok, _ := afero.Exists(fsys, "/etc"); ok {
		t.Error("escaped the directory")
	}
}
