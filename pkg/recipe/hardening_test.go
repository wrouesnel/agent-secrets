package recipe

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

func TestScrubForms(t *testing.T) {
	d := def("username-password")
	p, err := Prepare(d, secret.Fields{"username": secret.FromString("alice"), "password": secret.FromString("p@ss word/1\n")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	basic := base64.StdEncoding.EncodeToString([]byte("alice:p@ss word/1"))
	for _, out := range []string{
		"pw=p@ss word/1",                // trailing newline stripped
		`{"pw":"p@ss word/1\n"}`,        // JSON-escaped
		"url=p%40ss+word%2F1",           // query-escaped
		"Authorization: Basic " + basic, // HTTP Basic
		"b64=" + base64.RawURLEncoding.EncodeToString([]byte("p@ss word/1")), // URL-safe base64
	} {
		got := string(p.Scrub([]byte(out)))
		if strings.Contains(got, "word") || strings.Contains(got, basic) {
			t.Errorf("not scrubbed: %q -> %q", out, got)
		}
	}
	if got := string(p.Scrub([]byte("user alice"))); got != "user alice" {
		t.Errorf("username scrubbed: %q", got)
	}
}

func TestScrubDecodedAndOverlapping(t *testing.T) {
	d := &types.Def{Name: "x", Fields: map[string]types.Field{
		"key":   {Secret: true, Encoding: "base64"},
		"short": {Secret: true},
	}}
	p, err := Prepare(d, secret.Fields{
		"key":   secret.FromString(base64.StdEncoding.EncodeToString([]byte("hello world"))),
		"short": secret.FromString("hello"),
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	if got := string(p.Scrub([]byte("cat: hello world"))); got != "cat: [secret]" {
		t.Errorf("got %q", got)
	}
}

func TestRunTimeoutKillsBackgroundChildren(t *testing.T) {
	p := &Prepared{}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	var out strings.Builder
	start := time.Now()
	code, err := Run(ctx, []string{"sh", "-c", "sleep 30 & echo hi; sleep 30"}, p, "", Stdio{Out: &out, Err: &out}, true)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Fatalf("took %s", took)
	}
	if code != 128+15 {
		t.Errorf("exit code %d, want 143", code)
	}
}

func TestRunSignalExitCode(t *testing.T) {
	code, err := Run(context.Background(), []string{"sh", "-c", "kill -9 $$"}, &Prepared{}, "", Stdio{}, false)
	if err != nil || code != 137 {
		t.Fatalf("code %d err %v", code, err)
	}
}

func TestBadEnvNameAndFileName(t *testing.T) {
	if _, err := Prepare(def("api-token"), secret.Fields{"token": secret.FromString("abcdef")}, Options{Env: map[string]string{"A=B": "token"}}); err == nil {
		t.Error("invalid variable name accepted")
	}
	for in, want := range map[string]string{"..": "field..", "": "field", "a/b": "a_b", "cert": "cert"} {
		if got := fileName(in); got != want {
			t.Errorf("fileName(%q) = %q", in, got)
		}
	}
}
