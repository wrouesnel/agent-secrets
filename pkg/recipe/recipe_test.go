package recipe

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

// osFs backs the file recipe in tests, as it does in use: the child reads
// the files by path.
var osFs = afero.NewOsFs()

func def(name string) *types.Def {
	for _, d := range types.Builtins() {
		if d.Name == name {
			return &d
		}
	}
	panic(name)
}

func TestEnvAndScrub(t *testing.T) {
	p, err := Prepare(osFs, def("github-pat"), secret.Fields{"token": secret.FromString("ghp_abcdef"), "username": secret.FromString("alice")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	if !contains(p.Env, "GH_TOKEN=ghp_abcdef") || !contains(p.Env, "GITHUB_TOKEN=ghp_abcdef") {
		t.Fatal(p.Vars)
	}
	got := string(p.Scrub([]byte("user alice token ghp_abcdef b64 Z2hwX2FiY2RlZg==")))
	if got != "user alice token [secret] b64 [secret]" {
		t.Fatal(got)
	}
}

func TestOptionalFieldsOmitted(t *testing.T) {
	p, err := Prepare(osFs, def("aws-access-key"), secret.Fields{"access-key-id": secret.FromString("AKIA"), "secret-access-key": secret.FromString("sk")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	for _, v := range p.Vars {
		if v == "AWS_SESSION_TOKEN" || v == "AWS_REGION" {
			t.Fatalf("set %s without a value", v)
		}
	}
}

func TestFileRecipeDecodesBase64(t *testing.T) {
	d := &types.Def{Name: "example.com/cert", Fields: map[string]types.Field{"pem": {Secret: true, Encoding: "base64"}}}
	p, err := Prepare(osFs, d, secret.Fields{"pem": secret.FromString("aGVsbG8=")}, Options{Recipe: File})
	if err != nil {
		t.Fatal(err)
	}
	var path string
	for _, kv := range p.Env {
		if v, ok := strings.CutPrefix(kv, "SECRET_PEM_FILE="); ok {
			path = v
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "hello" {
		t.Fatalf("%v %q", err, data)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	p.Cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("temp file left behind")
	}
}

func TestOpaqueAndOverrides(t *testing.T) {
	p, err := Prepare(osFs, def("opaque"), secret.Fields{"cert-b64": secret.FromString("Y2VydA==")}, Options{Env: map[string]string{"CERT": "cert-b64"}})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	if !contains(p.Env, "SECRET_CERT_B64=Y2VydA==") || !contains(p.Env, "CERT=Y2VydA==") {
		t.Fatal(p.Vars)
	}
	if _, err := Prepare(osFs, def("opaque"), secret.Fields{"a": secret.FromString("x")}, Options{Env: map[string]string{"X": "missing"}}); err == nil {
		t.Fatal("override naming a missing field was accepted")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
