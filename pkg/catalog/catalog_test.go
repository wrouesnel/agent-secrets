package catalog

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

const testConfig = `
version: 1
backends:
  keyring: {kind: memory}
catalog:
  discover:
    - match: {service: github-pat}
      type: github-pat
      service: github.com
      id: github
      description: "GitHub PAT for {user}"
      fields: {token: secret, username: "attr:user"}
    - match: {protocol: https, server: "*"}
      type: git-host-credential
      service: "{server}"
      id: "git/{server}/{user}"
      fields: {password: secret, username: "attr:user"}
    - match: {service: s3}
      type: s3-credentials
      service: "{host}"
      id: "s3/{bucket}"
  hide:
    - match: {application: "*"}
  ask_only:
    - match: {service: gpg-passphrase}
      note: "Used only by the signing helper."
`

func testCatalog(t *testing.T, extra func(m *backend.Memory)) (*Catalog, *backend.Memory) {
	t.Helper()
	cfg, err := config.Parse(testConfig)
	if err != nil {
		t.Fatal(err)
	}
	m := backend.NewMemory("keyring")
	m.Put("GitHub PAT", backend.Ref{"service": "github-pat", "user": "alice", "purpose": "gh"}, "ghp_test")
	m.Put("Git: https://git.example.com/", backend.Ref{"protocol": "https", "server": "git.example.com", "user": "alice"}, "pw1")
	m.Put("Git: https://git.example.com/", backend.Ref{"protocol": "https", "server": "git.example.com", "user": "bot"}, "pw2")
	m.Put("Git: https://github.com/", backend.Ref{"protocol": "https", "server": "github.com", "user": "alice"}, "ghp_test")
	for f, v := range map[string]string{"access-key-id": "AK", "secret-access-key": "SK", "endpoint": "https://s3.example.com", "region": "us-east-1"} {
		m.Put("S3 "+f, backend.Ref{"service": "s3", "host": "s3.example.com", "bucket": "b1", "field": f}, v)
	}
	m.Put("cert", backend.Ref{"service": "tls", "host": "api.example.net", "field": "cert-b64"}, "Y2VydA==")
	m.Put("key", backend.Ref{"service": "tls", "host": "api.example.net", "field": "key-b64"}, "a2V5")
	m.Put("browser", backend.Ref{"application": "browser"}, "x")
	m.Put("gpg", backend.Ref{"service": "gpg-passphrase", "fingerprint": "ABCD"}, "x")
	if extra != nil {
		extra(m)
	}
	c, err := Build(context.Background(), cfg, map[string]backend.Backend{"keyring": m})
	if err != nil {
		t.Fatal(err)
	}
	return c, m
}

func fetch(t *testing.T, c *Catalog, q Query) (*Resolution, map[string]string) {
	t.Helper()
	r, err := c.Resolve(q)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	vals, err := c.Fetch(context.Background(), r)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	out := map[string]string{}
	for k, v := range vals {
		out[k] = v.Reveal()
	}
	vals.Wipe()
	return r, out
}

func TestDiscovery(t *testing.T) {
	c, _ := testCatalog(t, nil)
	var ids []string
	for _, e := range c.Entries {
		ids = append(ids, e.ID+":"+e.Type)
	}
	want := []string{
		"git/git.example.com/alice:git-host-credential",
		"git/git.example.com/bot:git-host-credential",
		"git/github.com/alice:git-host-credential",
		"github:github-pat",
		"gpg-passphrase/ABCD:opaque",
		"s3/b1:s3-credentials",
		"tls/api.example.net:opaque",
	}
	if !reflect.DeepEqual(ids, want) {
		t.Fatalf("got %v\nwant %v", ids, want)
	}
	if e := c.Find("gpg-passphrase/ABCD"); e.AskOnly == "" {
		t.Fatal("gpg entry should be ask-only")
	}
	if len(c.Problems) > 0 {
		t.Fatal(c.Problems)
	}
}

func TestExactType(t *testing.T) {
	c, _ := testCatalog(t, nil)
	r, v := fetch(t, c, Query{Type: "github-pat", Service: "github.com"})
	if r.Issued != "github-pat" || v["token"] != "ghp_test" || v["username"] != "alice" {
		t.Fatalf("%+v %v", r, v)
	}
}

func TestProjectionDown(t *testing.T) {
	c, _ := testCatalog(t, nil)
	// An api-token for github.com: answered by the PAT, projected down.
	r, v := fetch(t, c, Query{Type: "api-token", Service: "github.com"})
	if r.Issued != "api-token" || r.Entry.ID != "github" || v["token"] != "ghp_test" || v["scheme"] != "Bearer" {
		t.Fatalf("%+v %v", r, v)
	}
}

func TestExactBeatsProjection(t *testing.T) {
	c, _ := testCatalog(t, nil)
	// Both the git credential and the PAT could serve git-host-credential
	// for github.com; the exact type wins.
	r, _ := fetch(t, c, Query{Type: "git-host-credential", Service: "github.com"})
	if r.Entry.ID != "git/github.com/alice" {
		t.Fatalf("got %s", r.Entry.ID)
	}
}

func TestFallbackToGeneric(t *testing.T) {
	c, _ := testCatalog(t, nil)
	// No forgejo-token for git.example.com, but two git credentials: ambiguous.
	_, err := c.Resolve(Query{Type: "forgejo-token", Service: "git.example.com"})
	var amb *AmbiguousError
	if !errors.As(err, &amb) || amb.Type != "git-host-credential" {
		t.Fatalf("got %v", err)
	}
	// For github.com there is one git credential, so asking for a
	// forgejo-token falls back to it, and the answer says so.
	r, v := fetch(t, c, Query{Type: "forgejo-token", Service: "github.com"})
	if r.Issued != "git-host-credential" || r.Entry.ID != "git/github.com/alice" || v["username"] != "alice" || r.Note == "" {
		t.Fatalf("%+v %v", r, v)
	}
	if !reflect.DeepEqual(r.FallbackPath, []string{"forgejo-token", "git-host-credential"}) {
		t.Fatalf("path %v", r.FallbackPath)
	}
}

func TestAmbiguityResolvedByID(t *testing.T) {
	c, _ := testCatalog(t, nil)
	r, v := fetch(t, c, Query{Type: "username-password", ID: "git/git.example.com/bot"})
	if r.Issued != "username-password" || v["username"] != "bot" || v["password"] != "pw2" {
		t.Fatalf("%+v %v", r, v)
	}
	if _, err := c.Resolve(Query{Type: "github-pat", ID: "git/git.example.com/bot"}); err == nil {
		t.Fatal("a generic entry must never be presented as a more specific type")
	}
}

func TestFallbackToOpaque(t *testing.T) {
	c, _ := testCatalog(t, nil)
	r, v := fetch(t, c, Query{Type: "tls-client-cert", Service: "api.example.net"})
	if r.Issued != types.Opaque || v["cert-b64"] != "Y2VydA==" || r.Note == "" {
		t.Fatalf("%+v %v", r, v)
	}
	if !reflect.DeepEqual(r.FallbackPath, []string{"tls-client-cert", "opaque"}) {
		t.Fatalf("path %v", r.FallbackPath)
	}
}

func TestMultiFieldS3(t *testing.T) {
	c, _ := testCatalog(t, nil)
	r, v := fetch(t, c, Query{Type: "aws-access-key", Service: "s3.example.com"})
	if r.Issued != "aws-access-key" || v["access-key-id"] != "AK" || v["region"] != "us-east-1" {
		t.Fatalf("%+v %v", r, v)
	}
	if _, ok := v["endpoint"]; ok {
		t.Fatal("projection should drop fields the generic type doesn't have")
	}
}

func TestAskOnlyAndHidden(t *testing.T) {
	c, _ := testCatalog(t, nil)
	_, err := c.Resolve(Query{Type: "passphrase", Service: "gpg-passphrase"})
	var ask *AskOnlyError
	if !errors.As(err, &ask) {
		t.Fatalf("got %v", err)
	}
	if _, err := c.Resolve(Query{Service: "browser"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("hidden item: got %v", err)
	}
}

func TestPin(t *testing.T) {
	cfg, _ := config.Parse(testConfig + "types:\n  pin: [tls-client-cert]\n")
	_, m := testCatalog(t, nil)
	c, err := Build(context.Background(), cfg, map[string]backend.Backend{"keyring": m})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve(Query{Type: "tls-client-cert", Service: "api.example.net"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("pinned type fell back: %v", err)
	}
}

func TestSelfDescribedAndCreatedType(t *testing.T) {
	def := types.Def{
		Name:      "example.com/bmc-login",
		Fields:    map[string]types.Field{"username": {}, "password": {Secret: true}},
		Fallbacks: []types.Fallback{{Type: "username-password", Project: map[string]string{"username": "username", "password": "password"}}},
	}
	c, _ := testCatalog(t, func(m *backend.Memory) {
		if err := backend.DefineType(context.Background(), m, def); err != nil {
			t.Fatal(err)
		}
		m.Put("bmc", backend.Ref{
			backend.AttrType: def.Name, backend.AttrService: "bmc1.example.com", backend.AttrID: "bmc1",
			backend.AttrField: "password", "agent-secrets-f-username": "admin",
		}, "hunter2")
	})
	r, v := fetch(t, c, Query{Type: "username-password", Service: "bmc1.example.com"})
	if r.Entry.ID != "bmc1" || r.Entry.Type != def.Name || v["username"] != "admin" || v["password"] != "hunter2" {
		t.Fatalf("%+v %v", r.Entry, v)
	}
}

func TestDuplicateIDsAreAmbiguous(t *testing.T) {
	c, _ := testCatalog(t, func(m *backend.Memory) {
		for _, svc := range []string{"a.example.com", "b.example.com"} {
			m.Put("dup", backend.Ref{backend.AttrType: "api-token", backend.AttrService: svc, backend.AttrID: "same",
				backend.AttrField: "token"}, "tok-"+svc)
		}
	})
	for _, id := range []string{"same", "same-2"} {
		var amb *AmbiguousError
		if _, err := c.Resolve(Query{ID: id}); !errors.As(err, &amb) {
			t.Errorf("#%s: %v", id, err)
		}
	}
}

func TestDefaultIDSkipsExecKey(t *testing.T) {
	if got := defaultID(backend.Ref{"key": "web/example.com/alice", "service": "example.com", "user": "alice"}); got != "example.com/alice" {
		t.Errorf("with parsed attributes: %q", got)
	}
	if got := defaultID(backend.Ref{"key": "web/example.com/alice"}); got != "web/example.com/alice" {
		t.Errorf("key alone: %q", got)
	}
}

func TestServiceOnlyPrefersMoreSpecificType(t *testing.T) {
	c, _ := testCatalog(t, nil)
	// The PAT and the git credential for github.com are both alice's: the
	// PAT, which can stand in for the git credential, answers.
	r, err := c.Resolve(Query{Service: "github.com"})
	if err != nil || r.Entry.ID != "github" {
		t.Fatalf("%+v %v", r, err)
	}
	// Different accounts stay ambiguous.
	c, _ = testCatalog(t, func(m *backend.Memory) {
		m.Put("Git: https://github.com/", backend.Ref{"protocol": "https", "server": "github.com", "user": "bob"}, "x")
	})
	var amb *AmbiguousError
	if _, err := c.Resolve(Query{Service: "github.com"}); !errors.As(err, &amb) {
		t.Fatalf("different accounts: %v", err)
	}
}

func TestStatusRules(t *testing.T) {
	cfg, err := config.Parse(testConfig + `  status:
    - id: "git/git.example.com/bot"
      broken: true
      note: "revoked; not replaced"
    - match: {server: github.com, user: alice}
      note: "read-only"
`)
	if err != nil {
		t.Fatal(err)
	}
	m := backend.NewMemory("keyring")
	m.Put("a", backend.Ref{"protocol": "https", "server": "git.example.com", "user": "alice"}, "pw1")
	m.Put("b", backend.Ref{"protocol": "https", "server": "git.example.com", "user": "bot"}, "pw2")
	m.Put("c", backend.Ref{"protocol": "https", "server": "github.com", "user": "alice"}, "pw3")
	c, err := Build(context.Background(), cfg, map[string]backend.Backend{"keyring": m})
	if err != nil {
		t.Fatal(err)
	}
	bot := c.Find("git/git.example.com/bot")
	if !bot.Broken || bot.Note != "revoked; not replaced" {
		t.Errorf("bot: %+v", bot)
	}
	if e := c.Find("git/github.com/alice"); e.Broken || e.Note != "read-only" {
		t.Errorf("attribute match: %+v", e)
	}
	// The working entry wins over the broken one; a broken entry alone is
	// still used.
	if r, err := c.Resolve(Query{Type: "git-host-credential", Service: "git.example.com"}); err != nil || r.Entry.ID != "git/git.example.com/alice" {
		t.Errorf("%+v %v", r, err)
	}
	if r, err := c.Resolve(Query{ID: "git/git.example.com/bot"}); err != nil || !r.Entry.Broken {
		t.Errorf("by id: %+v %v", r, err)
	}

	for _, bad := range []string{
		"  status:\n    - note: x\n",
		"  status:\n    - id: a\n",
		"  status:\n    - id: \"[\"\n      note: x\n",
	} {
		if _, err := config.Parse(testConfig + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
