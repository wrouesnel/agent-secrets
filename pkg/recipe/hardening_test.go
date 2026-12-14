package recipe

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wrouesnel/agent-secrets/pkg/secret"
	"github.com/wrouesnel/agent-secrets/pkg/types"
)

func TestScrubForms(t *testing.T) {
	d := def("username-password")
	p, err := Prepare(osFs, d, secret.Fields{"username": secret.FromString("alice"), "password": secret.FromString("p@ss word/1\n")}, Options{})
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
	p, err := Prepare(osFs, d, secret.Fields{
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
	if _, err := Prepare(osFs, def("api-token"), secret.Fields{"token": secret.FromString("abcdef")}, Options{Env: map[string]string{"A=B": "token"}}); err == nil {
		t.Error("invalid variable name accepted")
	}
	for in, want := range map[string]string{"..": "field..", "": "field", "a/b": "a_b", "cert": "cert"} {
		if got := fileName(in); got != want {
			t.Errorf("fileName(%q) = %q", in, got)
		}
	}
}

func TestSweepStaleRemovesOnlyDeadOwners(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", base)
	if got := TempBase(osFs); got != base {
		t.Fatalf("TempBase = %q, want %q", got, base)
	}
	// A pid far above any pid_max is never alive.
	dead := filepath.Join(base, tempDirPrefix+"999999999-123")
	mine := filepath.Join(base, tempPrefix()+"456")
	other := filepath.Join(base, "unrelated-999999999-1")
	for _, d := range []string{dead, mine, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if n := SweepStale(context.Background(), osFs); n != 1 {
		t.Errorf("removed %d, want 1", n)
	}
	if _, err := os.Stat(dead); !os.IsNotExist(err) {
		t.Error("dead process's directory left behind")
	}
	for _, d := range []string{mine, other} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("%s removed: %v", filepath.Base(d), err)
		}
	}
}

func TestFileRecipeUsesRuntimeDir(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", base)
	p, err := Prepare(osFs, def("api-token"), secret.Fields{"token": secret.FromString("abcdef")}, Options{Recipe: File})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	for _, kv := range p.Env {
		_, path, _ := strings.Cut(kv, "=")
		if !strings.HasPrefix(path, base+string(filepath.Separator)+tempPrefix()) {
			t.Errorf("file %q not in a per-process directory under %q", path, base)
		}
	}
}

func TestScrubWriterAcrossWrites(t *testing.T) {
	p, err := Prepare(osFs, def("api-token"), secret.Fields{"token": secret.FromString("tok-ABCDEFGH")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	var out strings.Builder
	w := p.ScrubWriter(&out)
	// The value split across writes, a partial match that turns out not to
	// be one, and a value at the very end.
	for _, chunk := range []string{"a tok-AB", "CDEFGH b ", "tok-ABX c ", "tok-ABCD", "EFGH"} {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "tok-ABCDEFGH") {
			t.Fatalf("value written: %q", out.String())
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), "a [secret] b tok-ABX c [secret]"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestScrubPartialValues(t *testing.T) {
	tok := "ghp_Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7c" // 40 characters
	p, err := Prepare(osFs, def("api-token"), secret.Fields{"token": secret.FromString(tok)}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	for _, in := range []string{
		tok[:30],                     // truncated, as ${T%??????????}
		"Bearer " + tok[:20] + "...", // a debug log's prefix
		"x" + tok[10:24] + "y",       // from the middle
	} {
		got := string(p.Scrub([]byte(in)))
		for i := 0; i+fragmentLen <= len(tok); i++ {
			if strings.Contains(got, tok[i:i+fragmentLen]) {
				t.Errorf("%q -> %q still has %q", in, got, tok[i:i+fragmentLen])
				break
			}
		}
	}
	// Fewer than fragmentLen characters, and ordinary text, pass through.
	for _, in := range []string{tok[:11], "the quick brown fox", "ghp_ is a GitHub prefix"} {
		if got := string(p.Scrub([]byte(in))); got != in {
			t.Errorf("%q -> %q", in, got)
		}
	}
}

func TestScrubMultiLineValue(t *testing.T) {
	// Lower-case-only random values, as COPR issues, must be caught too.
	cfg := "[copr-cli]\nlogin = xqpvwmzrtkfjhsdl\nusername = alice\ntoken = kdqlmpxzvbncytrwhgfsaejoui\npin: \"short123\"\ncopr_url = https://copr.example.org\n"
	p, err := Prepare(osFs, def("opaque"), secret.Fields{"config": secret.FromString(cfg)}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	out := string(p.Scrub([]byte("token = kdqlmpxzvbncytrwhgfsaejoui\nlogin = xqpvwmzrtkfjhsdl\npin=short123\n")))
	for _, leak := range []string{"kdqlmpxzvbnc", "xqpvwmzrtkfj", "short123"} {
		if strings.Contains(out, leak) {
			t.Errorf("%q leaked: %q", leak, out)
		}
	}
	// A part of a lower-case token on its own.
	if out := string(p.Scrub([]byte("tok mpxzvbncytrwhg"))); strings.Contains(out, "mpxzvbncytrw") {
		t.Errorf("fragment leaked: %q", out)
	}
	// Short words in the value are left alone.
	if out := string(p.Scrub([]byte("user alice"))); out != "user alice" {
		t.Errorf("%q", out)
	}
}

func TestScrubWriterPartialAcrossWrites(t *testing.T) {
	tok := "ghp_Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7c"
	p, err := Prepare(osFs, def("api-token"), secret.Fields{"token": secret.FromString(tok)}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Cleanup()
	var out strings.Builder
	w := p.ScrubWriter(&out)
	// A truncated token split mid-run across writes.
	for _, chunk := range []string{"tok=" + tok[:8], tok[8:30], "\n"} {
		_, _ = w.Write([]byte(chunk))
	}
	_ = w.Close()
	if strings.Contains(out.String(), tok[:fragmentLen]) || strings.Contains(out.String(), tok[8:20]) {
		t.Errorf("partial value leaked: %q", out.String())
	}
}
