package channel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/wrouesnel/agent-secrets/pkg/config"
)

func secretRequest() Request {
	return Request{
		ID: "r-0123456789", Kind: KindSecret, Type: "github-pat", Service: "github.com",
		Reason: "push a branch", Account: "octocat", Scopes: []string{"repo", "workflow"},
		Requester: "session:abc", Fields: []string{"token*", "username"},
		Attributes: map[string]string{"service": "github-pat", "user": "octocat"},
	}
}

func TestNew(t *testing.T) {
	if _, err := New("d", config.ChannelConfig{Kind: "delegate"}); err != nil {
		t.Error(err)
	}
	if _, err := New("e", config.ChannelConfig{Kind: "exec"}); err == nil {
		t.Error("exec channel without a command accepted")
	}
	if _, err := New("x", config.ChannelConfig{Kind: "carrier-pigeon"}); err == nil {
		t.Error("unknown kind accepted")
	}
}

func TestMessageSecret(t *testing.T) {
	msg := Message(secretRequest())
	for _, want := range []string{
		"request r-0123456789: please provide a github-pat secret for github.com.",
		"Reason: push a branch", "Account: octocat", "Scopes or access needed: repo, workflow",
		"Fields (* = secret): token*, username", "Requested by: session:abc",
		// Attributes are sorted, so the message is stable.
		"service github-pat user octocat",
		"agent-secrets status r-0123456789",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
}

func TestMessageReviews(t *testing.T) {
	store := Message(Request{ID: "p-0123456789", Kind: KindStoreReview, Type: "api-token", Service: "example.com",
		Shapes: map[string]string{"token": "40 chars, base62"}, Attributes: map[string]string{"service": "example.com"}})
	for _, want := range []string{"asks to store a secret (api-token for example.com)", "Value token: 40 chars, base62",
		"triage verify p-0123456789", "triage approve p-0123456789", "Would be stored under: service example.com"} {
		if !strings.Contains(store, want) {
			t.Errorf("store review lacks %q:\n%s", want, store)
		}
	}
	typ := Message(Request{ID: "t-0123456789", Kind: KindTypeReview, Type: "example.com/widget-key"})
	if !strings.Contains(typ, "define a new secret type") || strings.Contains(typ, "triage verify") {
		t.Errorf("type review message:\n%s", typ)
	}
}

func TestDelegateSend(t *testing.T) {
	ch, _ := New("ask", config.ChannelConfig{Kind: "delegate", To: "secret-keeper"})
	res, err := ch.Send(context.Background(), secretRequest())
	if err != nil || res.Status != StatusDelegated || res.To != "secret-keeper" || res.Channel != "ask" {
		t.Fatalf("%+v %v", res, err)
	}
	if res.How == "" || res.Message != Message(secretRequest()) {
		t.Errorf("%+v", res)
	}
}

func TestExecArgs(t *testing.T) {
	e := &Exec{name: "e", cfg: config.ChannelConfig{Kind: "exec",
		Command: []string{"prompt", "--title", "{title}", "--id={id}", "{attrs...}", "{service}:{scopes}", "{unknown}"}}}
	got, err := e.Args(secretRequest())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"prompt", "--title", "Secret needed: github-pat for github.com", "--id=r-0123456789",
		"service", "github-pat", "user", "octocat", "github.com:repo,workflow", ""}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	r := secretRequest()
	r.ProposedID = "my-token"
	if got, _ := e.Args(r); got[2] != "Secret needed: my-token" {
		t.Errorf("label %q", got[2])
	}
	r.Kind = KindStoreReview
	if got, _ := e.Args(r); got[2] != "Review agent-secrets request r-0123456789" {
		t.Errorf("review title %q", got[2])
	}
}

func TestExecArgsRefusesInjectedOptions(t *testing.T) {
	e := &Exec{name: "e", cfg: config.ChannelConfig{Command: []string{"prompt", "{service}", "{attrs...}"}}}
	r := secretRequest()
	r.Service = "--exec=evil"
	if _, err := e.Args(r); err == nil {
		t.Error("value expanding to an option accepted")
	}
	for _, attrs := range []map[string]string{{"-o": "x"}, {"k": "--flag"}} {
		r := secretRequest()
		r.Attributes = attrs
		if _, err := e.Args(r); err == nil {
			t.Errorf("attributes %v accepted", attrs)
		}
	}
}

func TestExecSend(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "request.json")
	run := func(script string, stores bool, kind string) Result {
		t.Helper()
		e := &Exec{name: "e", cfg: config.ChannelConfig{Kind: "exec", Stores: stores,
			Command: []string{"sh", "-c", script, "sh", out}}}
		r := secretRequest()
		r.Kind = kind
		res, err := e.Send(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := run(`printf '%s' "$AGENT_SECRETS_REQUEST" > "$1"`, true, KindSecret); res.Status != StatusStored {
		t.Errorf("%+v", res)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got Request
	if err := json.Unmarshal(data, &got); err != nil || got.ID != "r-0123456789" {
		t.Errorf("AGENT_SECRETS_REQUEST: %s %v", data, err)
	}
	cases := []struct {
		script string
		stores bool
		kind   string
		want   string
	}{
		{"exit 0", false, KindSecret, StatusNotified},
		{"exit 0", true, KindStoreReview, StatusNotified},
		{"exit 3", true, KindSecret, StatusDeclined},
		{"exit 4", true, KindSecret, StatusExpired},
		{"echo broken >&2; exit 1", true, KindSecret, StatusFailed},
	}
	for _, c := range cases {
		if res := run(c.script, c.stores, c.kind); res.Status != c.want {
			t.Errorf("%q: %+v, want %s", c.script, res, c.want)
		}
	}
	if res := run("echo broken >&2; exit 1", false, KindSecret); !strings.Contains(res.Detail, "broken") {
		t.Errorf("failure detail %q", res.Detail)
	}
}

func TestExecReturns(t *testing.T) {
	run := func(returns, script string, fields []string) Result {
		t.Helper()
		e := &Exec{name: "e", cfg: config.ChannelConfig{Kind: "exec", Returns: returns,
			Command: []string{"sh", "-c", script}}}
		r := secretRequest()
		r.Fields = fields
		res, err := e.Send(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := run("value", `printf 'sekrit\n'; echo oops >&2`, []string{"token*", "header"})
	if res.Status != StatusStored || res.Values["token"].Reveal() != "sekrit" || len(res.Values) != 1 {
		t.Errorf("value: %+v", res)
	}
	if res := run("value", `printf x`, []string{"password*", "username", "otp*"}); res.Status != StatusFailed ||
		!strings.Contains(res.Detail, "returns: json") {
		t.Errorf("several secret fields: %+v", res)
	}
	res = run("json", `printf '{"password":"p","username":"","otp":"1"}'`, nil)
	if res.Status != StatusStored || len(res.Values) != 2 || res.Values["otp"].Reveal() != "1" {
		t.Errorf("json: %+v", res)
	}
	// A failure never quotes the answer.
	if res := run("json", `printf 'not-json-sekrit'`, nil); res.Status != StatusFailed || strings.Contains(res.Detail, "sekrit") {
		t.Errorf("bad json: %+v", res)
	}
	if res := run("value", `printf sekrit; exit 3`, []string{"token*"}); res.Status != StatusDeclined || res.Values != nil {
		t.Errorf("declined: %+v", res)
	}
	if res := run("value", `printf sekrit; echo broke >&2; exit 1`, []string{"token*"}); res.Status != StatusFailed ||
		strings.Contains(res.Detail, "sekrit") || !strings.Contains(res.Detail, "broke") {
		t.Errorf("failed: %+v", res)
	}
}
