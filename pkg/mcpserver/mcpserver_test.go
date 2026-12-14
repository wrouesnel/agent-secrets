package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/wrouesnel/agent-secrets/pkg/backend"
	"github.com/wrouesnel/agent-secrets/pkg/broker"
	"github.com/wrouesnel/agent-secrets/pkg/config"
)

const cfgText = `
version: 1
backends:
  kr: {kind: memory}
catalog:
  discover:
    - match: {service: github-pat}
      type: github-pat
      service: github.com
      id: github
      fields: {token: secret, username: "attr:user"}
channels:
  manager: {kind: delegate, to: secret-manager, how: "send it with SendMessage"}
request: {channels: [manager]}
store: {policy: triage, backend: kr, reviewer: {channel: manager}}
`

type harness struct {
	t      *testing.T
	ctx    context.Context
	client *mcp.ClientSession
}

func connect(t *testing.T, b *broker.Broker, triageRole bool, name string) *harness {
	t.Helper()
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	if _, err := New(b, triageRole).MCP("test").Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: name, Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return &harness{t: t, ctx: ctx, client: cs}
}

func (h *harness) call(name string, args any) (map[string]any, bool) {
	h.t.Helper()
	res, err := h.client.CallTool(h.ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		h.t.Fatalf("%s: %v", name, err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if res.IsError {
		return map[string]any{"error": text}, false
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		h.t.Fatalf("%s: %v: %s", name, err, text)
	}
	return out, true
}

func setup(t *testing.T) (*broker.Broker, *backend.Memory) {
	t.Helper()
	cfg, err := config.Parse(cfgText)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDir = t.TempDir()
	m := backend.NewMemory("kr")
	m.Put("pat", backend.Ref{"service": "github-pat", "user": "alice"}, "ghp_secretvalue")
	b, err := broker.Open(context.Background(), cfg, map[string]backend.Backend{"kr": m}, "")
	if err != nil {
		t.Fatal(err)
	}
	return b, m
}

func TestTools(t *testing.T) {
	b, _ := setup(t)
	h := connect(t, b, false, "agent-a")
	tools, err := h.client.ListTools(h.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if strings.HasPrefix(tl.Name, "triage_") {
			t.Fatal("triage tools offered without the triage role")
		}
	}
	if !strings.Contains(h.client.InitializeResult().Instructions, "find_secret") {
		t.Fatal("instructions missing")
	}

	wantTools := []string{"find_secret", "get_secret_value", "request_secret", "run_with_secret", "secret_types", "store_secret"}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != strings.Join(wantTools, ",") {
		t.Errorf("tools %v, want %v", names, wantTools)
	}

	out, ok := h.call("find_secret", map[string]any{"type": "api-token", "service": "github.com"})
	if !ok || out["type"] != "api-token" || out["id"] != "github" || !strings.Contains(out["exec"].(string), "exec") {
		t.Fatalf("%v", out)
	}
	if _, has := out["entry"]; has {
		t.Errorf("compact find has the full entry: %v", out)
	}
	if out, ok := h.call("find_secret", map[string]any{"type": "api-token", "service": "github.com", "verbose": true}); !ok ||
		out["entry"].(map[string]any)["fields"] == nil {
		t.Errorf("verbose find: %v", out)
	}

	// No arguments lists, compactly.
	out, ok = h.call("find_secret", map[string]any{})
	if !ok || len(out["entries"].([]any)) == 0 {
		t.Fatalf("list: %v", out)
	}
	if e := out["entries"].([]any)[0].(map[string]any); e["fields"] != nil || e["backend"] != nil {
		t.Errorf("compact list has attributes: %v", e)
	}

	out, ok = h.call("secret_types", map[string]any{"query": "github"})
	if !ok || !strings.Contains(fmt.Sprint(out["types"]), "falls_back_to") {
		t.Errorf("secret_types: %v", out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "ghp_secretvalue") {
		t.Fatal("find_secret leaked the value")
	}

	out, ok = h.call("run_with_secret", map[string]any{"type": "github-pat", "service": "github.com", "argv": []string{"sh", "-c", `echo "token=$GH_TOKEN"`}})
	if !ok || !strings.Contains(out["stdout"].(string), "token=[secret]") {
		t.Fatalf("%v", out)
	}

	out, ok = h.call("get_secret_value", map[string]any{"type": "github-pat", "service": "github.com"})
	if ok || !strings.Contains(out["error"].(string), "recipe") {
		t.Fatalf("value returned: %v", out)
	}

	out, ok = h.call("find_secret", map[string]any{"type": "api-token", "service": "api.example.com"})
	if ok || !strings.Contains(out["error"].(string), "request_secret") {
		t.Fatalf("%v", out)
	}
	out, ok = h.call("request_secret", map[string]any{"type": "api-token", "service": "api.example.com", "reason": "deploy"})
	if !ok || out["status"] != "delegated" {
		t.Fatalf("%v", out)
	}
	if st, ok := h.call("request_secret", map[string]any{"id": out["id"]}); !ok || st["request"].(map[string]any)["status"] != "delegated" {
		t.Errorf("status by id: %v", st)
	}
	if bad, ok := h.call("request_secret", map[string]any{"type": "api-token"}); ok {
		t.Errorf("request without service and reason accepted: %v", bad)
	}
	results := out["results"].([]any)
	msg := results[0].(map[string]any)["message"].(string)
	if !strings.Contains(msg, "agent-secrets-type api-token") || results[0].(map[string]any)["to"] != "secret-manager" {
		t.Fatalf("delegate message: %s", msg)
	}
}

func TestStoreAndTriageOverMCP(t *testing.T) {
	b, _ := setup(t)
	t.Setenv("AGENT_SECRETS_SESSION", "")
	t.Setenv("CLAUDE_CODE_SESSION_ID", "agent-session")
	agent := connect(t, b, false, "agent")
	out, ok := agent.call("store_secret", map[string]any{
		"type": "example.com/widget-key", "service": "widgets.example.com", "reason": "generated during setup",
		"fields": map[string]string{"key": "wk-0123456789"},
		"type_definition": map[string]any{"name": "example.com/widget-key", "fields": map[string]any{"key": map[string]any{"secret": true}},
			"fallbacks": []any{map[string]any{"type": "api-token", "project": map[string]string{"token": "key"}}}},
	})
	if !ok {
		t.Fatalf("%v", out)
	}
	id := out["record"].(map[string]any)["id"].(string)
	if out["reviewer"].(map[string]any)["status"] != "delegated" {
		t.Fatalf("%v", out)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "wk-0123456789") {
		t.Fatal("store result leaked the value")
	}

	// The same session can't approve its own request.
	self := connect(t, b, true, "agent")
	if out, ok := self.call("triage_approve", map[string]any{"id": id}); ok {
		t.Fatalf("self-approval allowed: %v", out)
	}
	t.Setenv("CLAUDE_CODE_SESSION_ID", "reviewer-session")
	reviewer := connect(t, b, true, "reviewer")
	if out, ok := reviewer.call("triage_list", map[string]any{}); !ok || len(out["records"].([]any)) != 1 {
		t.Fatalf("%v", out)
	}
	out, ok = reviewer.call("triage_approve", map[string]any{"id": id, "final_id": "widgets"})
	if !ok || out["status"] != "approved" {
		t.Fatalf("%v", out)
	}
	out, ok = agent.call("find_secret", map[string]any{"type": "api-token", "service": "widgets.example.com"})
	if !ok || out["id"] != "widgets" || out["type"] != "api-token" {
		t.Fatalf("%v", out)
	}
}
